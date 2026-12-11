// iptvscanner by qwerttvv is marked with CC0 1.0 Universal.
// https://creativecommons.org/publicdomain/zero/1.0/
// https://github.com/qwerttvv/Beijing-IPTV

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"golang.org/x/net/ipv4"
)

var (
	globalHandle   *pcap.Handle
	globalIPv4Conn *ipv4.PacketConn
	stdinReader    = bufio.NewReader(os.Stdin)
)

const (
	defaultScanDurationMs int64 = 2222
	minScanDurationMs     int64 = 666

	pcapReadTimeout = 100 * time.Millisecond
	pcapBufferSize  = 4 * 1024 * 1024

	etherTypeIPv4 uint16 = 0x0800
	etherTypeVLAN uint16 = 0x8100
	etherTypeQinQ uint16 = 0x88a8

	maxVLANDepth = 3
)

type pcapReadError struct {
	err error
}

func (e *pcapReadError) Error() string {
	return fmt.Sprintf("PCAP 数据包读取失败: %v", e.err)
}

func (e *pcapReadError) Unwrap() error {
	return e.err
}

type multicastJoinError struct {
	ip  net.IP
	err error
}

func (e *multicastJoinError) Error() string {
	return fmt.Sprintf("加入多播组 %v 失败: %v", e.ip, e.err)
}

func (e *multicastJoinError) Unwrap() error {
	return e.err
}

type multicastLeaveError struct {
	ip  net.IP
	err error
}

func (e *multicastLeaveError) Error() string {
	return fmt.Sprintf("离开多播组 %v 失败: %v", e.ip, e.err)
}

func (e *multicastLeaveError) Unwrap() error {
	return e.err
}

type pcapStatsError struct {
	err error
}

func (e *pcapStatsError) Error() string {
	return fmt.Sprintf("获取 PCAP 统计信息失败: %v", e.err)
}

func (e *pcapStatsError) Unwrap() error {
	return e.err
}

type pcapDropError struct {
	packetsDropped   uint32
	packetsIfDropped uint32
}

func (e *pcapDropError) Error() string {
	return fmt.Sprintf(
		"PCAP 报告扫描期间发生数据包丢失: 内核丢包 %d, 网卡丢包 %d",
		e.packetsDropped,
		e.packetsIfDropped,
	)
}

type pcapStatsSnapshot struct {
	packetsDropped   uint32
	packetsIfDropped uint32
}

func getPcapStats() (pcapStatsSnapshot, error) {
	stats, err := globalHandle.Stats()
	if err != nil {
		return pcapStatsSnapshot{}, &pcapStatsError{err: err}
	}

	return pcapStatsSnapshot{
		packetsDropped:   uint32(stats.PacketsDropped),
		packetsIfDropped: uint32(stats.PacketsIfDropped),
	}, nil
}

func counterDelta(before, after uint32) uint32 {
	if after >= before {
		return after - before
	}

	const (
		maxUint32  uint32 = 1<<32 - 1
		wrapWindow uint32 = 1 << 20
	)

	if before > maxUint32-wrapWindow && after < wrapWindow {
		return after - before
	}

	return after
}

func ipToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}

	return binary.BigEndian.Uint32(ip4)
}

func uint32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

func ipv4RangeBPFExpression(highField, lowField string, startIP, endIP uint32) string {
	startHigh := uint16(startIP >> 16)
	startLow := uint16(startIP)
	endHigh := uint16(endIP >> 16)
	endLow := uint16(endIP)

	lowerBound := fmt.Sprintf(
		"(%s > 0x%04x or (%s = 0x%04x and %s >= 0x%04x))",
		highField, startHigh, highField, startHigh, lowField, startLow,
	)
	upperBound := fmt.Sprintf(
		"(%s < 0x%04x or (%s = 0x%04x and %s <= 0x%04x))",
		highField, endHigh, highField, endHigh, lowField, endLow,
	)

	return "(" + lowerBound + " and " + upperBound + ")"
}

func buildBPFFilter(linkType layers.LinkType, startIP, endIP uint32) string {
	if linkType != layers.LinkTypeEthernet {
		return "udp and ip and " + ipv4RangeBPFExpression(
			"ip[16:2]",
			"ip[18:2]",
			startIP,
			endIP,
		)
	}

	clauses := make([]string, 0, maxVLANDepth+1)

	for vlanDepth := 0; vlanDepth <= maxVLANDepth; vlanDepth++ {
		etherTypeOffset := 12 + vlanDepth*4
		ipOffset := 14 + vlanDepth*4

		parts := make([]string, 0, vlanDepth+6)

		for depth := 0; depth < vlanDepth; depth++ {
			offset := 12 + depth*4
			parts = append(parts, fmt.Sprintf(
				"(ether[%d:2] = 0x%04x or ether[%d:2] = 0x%04x)",
				offset, etherTypeVLAN,
				offset, etherTypeQinQ,
			))
		}

		parts = append(parts, fmt.Sprintf(
			"ether[%d:2] = 0x%04x",
			etherTypeOffset,
			etherTypeIPv4,
		))

		parts = append(parts, fmt.Sprintf("ether[%d] = 17", ipOffset+9))

		parts = append(parts, fmt.Sprintf(
			"(ether[%d:2] & 0x1fff = 0)",
			ipOffset+6,
		))

		parts = append(parts, ipv4RangeBPFExpression(
			fmt.Sprintf("ether[%d:2]", ipOffset+16),
			fmt.Sprintf("ether[%d:2]", ipOffset+18),
			startIP,
			endIP,
		))

		clauses = append(clauses, "("+strings.Join(parts, " and ")+")")
	}

	return strings.Join(clauses, " or ")
}

func buildOutboundFallbackFilter(filter string, linkType layers.LinkType, iface *net.Interface) string {
	if linkType == layers.LinkTypeEthernet && iface != nil && len(iface.HardwareAddr) == 6 {
		return "(" + filter + ") and not ether src " + iface.HardwareAddr.String()
	}
	return filter
}

func isLocalOutboundPacket(
	packet gopacket.Packet,
	ipLayer *layers.IPv4,
	linkType layers.LinkType,
	iface *net.Interface,
	ifaceIPs []net.IP,
) bool {
	if linkType == layers.LinkTypeEthernet && iface != nil && len(iface.HardwareAddr) == 6 {
		if ethLayer, ok := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
			if string(ethLayer.SrcMAC) == string(iface.HardwareAddr) {
				return true
			}
		}
	}

	for _, localIP := range ifaceIPs {
		if ipLayer.SrcIP.Equal(localIP) {
			return true
		}
	}

	return false
}

func udpDestinationPort(packet gopacket.Packet, ipLayer *layers.IPv4) (uint16, bool) {
	if ipLayer == nil || ipLayer.Protocol != layers.IPProtocolUDP || ipLayer.FragOffset != 0 {
		return 0, false
	}

	if ipLayer.Flags&layers.IPv4MoreFragments != 0 {
		if len(ipLayer.Payload) < 8 {
			return 0, false
		}

		udpLength := binary.BigEndian.Uint16(ipLayer.Payload[4:6])
		if udpLength < 8 {
			return 0, false
		}

		return binary.BigEndian.Uint16(ipLayer.Payload[2:4]), true
	}

	udpLayer, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok {
		return 0, false
	}

	return uint16(udpLayer.DstPort), true
}

func readUserInput(prompt string) (string, error) {
	fmt.Print(prompt)

	input, err := stdinReader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("读取输入失败: %w", err)
	}

	if errors.Is(err, io.EOF) && input == "" {
		return "", errors.New("输入已结束")
	}

	return strings.TrimSpace(input), nil
}

func readChoice(prompt string, max int) (int, error) {
	input, err := readUserInput(prompt)
	if err != nil {
		return 0, err
	}

	choice, err := strconv.Atoi(input)
	if err != nil || choice < 1 || choice > max {
		return 0, errors.New("编号无效或超出范围")
	}

	return choice - 1, nil
}

func chooseInterface() (*net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("获取网络接口失败: %w", err)
	}

	var validIfaces []net.Interface

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		validIfaces = append(validIfaces, iface)
	}

	if len(validIfaces) == 0 {
		return nil, errors.New("未找到可用的多播网络接口")
	}

	fmt.Print("\n选择网络接口:\n\n")

	for i, iface := range validIfaces {
		fmt.Printf("%d. 名称: %s\n", i+1, iface.Name)

		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				fmt.Printf("   %s\n", addr.String())
			}
		}
	}

	index, err := readChoice("\n输入接口编号: ", len(validIfaces))
	if err != nil {
		return nil, err
	}

	return &validIfaces[index], nil
}

func extractIPv4s(iface *net.Interface) []net.IP {
	var ips []net.IP

	addrs, err := iface.Addrs()
	if err != nil {
		return ips
	}

	seen := make(map[string]bool)

	for _, addr := range addrs {
		var ip net.IP

		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}

		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}

		if ip4.IsLoopback() ||
			ip4.IsLinkLocalUnicast() ||
			ip4.IsUnspecified() ||
			ip4.IsMulticast() {
			continue
		}

		key := ip4.String()
		if seen[key] {
			continue
		}

		seen[key] = true
		ips = append(ips, append(net.IP(nil), ip4...))
	}

	return ips
}

func printPcapDevices(devices []pcap.Interface) (string, error) {
	if len(devices) == 0 {
		return "", errors.New("没有可供选择的 PCAP 设备")
	}

	fmt.Println("\n未找到唯一匹配的 PCAP 设备，请手动选择:")

	for i, dev := range devices {
		fmt.Printf("%d. 名称: %s, 描述: %s\n",
			i+1, dev.Name, dev.Description)
	}

	index, err := readChoice("\n输入设备编号: ", len(devices))
	if err != nil {
		return "", err
	}

	return devices[index].Name, nil
}

func choosePcapDevice(iface *net.Interface, ifaceIPs []net.IP) (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		if runtime.GOOS == "windows" {
			return "", fmt.Errorf(
				"无法加载或查找 PCAP 设备: %w\n请安装 Npcap，并确保安装时勾选“Install Npcap in WinPcap API-compatible Mode”（WinPcap 兼容模式）。如果已经安装，请检查 Npcap 是否正确安装",
				err,
			)
		}

		return "", fmt.Errorf("查找 pcap 设备失败: %w", err)
	}

	if len(devices) == 0 {
		if runtime.GOOS == "windows" {
			return "", errors.New(
				"未找到 pcap 设备！请安装 Npcap，并确保安装时勾选 WinPcap 兼容模式",
			)
		}

		return "", errors.New(
			"未找到 pcap 设备！请检查系统是否安装并正确配置 libpcap",
		)
	}

	matchedDevices := make(map[string]bool)

	for _, dev := range devices {
		for _, pcapAddr := range dev.Addresses {
			pcapIP := pcapAddr.IP.To4()
			if pcapIP == nil {
				continue
			}

			if pcapIP.IsLoopback() ||
				pcapIP.IsLinkLocalUnicast() ||
				pcapIP.IsUnspecified() ||
				pcapIP.IsMulticast() {
				continue
			}

			for _, ip := range ifaceIPs {
				if pcapIP.Equal(ip) {
					matchedDevices[dev.Name] = true
					break
				}
			}
		}
	}

	if len(matchedDevices) == 1 {
		for name := range matchedDevices {
			return name, nil
		}
	}

	if len(matchedDevices) > 1 {
		fmt.Println("发现多个 IPv4 地址匹配的 PCAP 设备。")
		return printPcapDevices(devices)
	}

	for _, dev := range devices {
		if dev.Name == iface.Name {
			return dev.Name, nil
		}
	}

	var descriptionMatches []string
	for _, dev := range devices {
		if iface.Name != "" && strings.Contains(dev.Description, iface.Name) {
			descriptionMatches = append(descriptionMatches, dev.Name)
		}
	}

	if len(descriptionMatches) == 1 {
		return descriptionMatches[0], nil
	}

	return printPcapDevices(devices)
}

func scanIP(
	ip net.IP,
	iface *net.Interface,
	ifaceIPs []net.IP,
	useDirectionFallback bool,
	scanDuration time.Duration,
) (map[uint16]bool, error) {
	openPorts := make(map[uint16]bool)

	ip4 := ip.To4()
	if ip4 == nil || !ip4.IsMulticast() {
		return openPorts, fmt.Errorf("%v 不是有效的 IPv4 多播地址", ip)
	}

	multicastAddr := &net.UDPAddr{IP: ip4}

	if err := globalIPv4Conn.JoinGroup(iface, multicastAddr); err != nil {
		return openPorts, &multicastJoinError{
			ip:  append(net.IP(nil), ip4...),
			err: err,
		}
	}

	scanStart := time.Now()
	deadline := scanStart.Add(scanDuration)

	var readErr error
	var decodeErrors uint64
	var capturedPackets uint64
	var matchedPackets uint64

	for {
		draining := !time.Now().Before(deadline)

		data, captureInfo, err := globalHandle.ReadPacketData()
		readTime := time.Now()

		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				if draining || !readTime.Before(deadline) {
					break
				}
				continue
			}

			readErr = &pcapReadError{err: err}
			break
		}

		if len(data) == 0 {
			if draining || !readTime.Before(deadline) {
				break
			}
			continue
		}

		capturedPackets++

		packetTime := captureInfo.Timestamp
		if packetTime.IsZero() {
			packetTime = readTime
		}

		if packetTime.After(deadline) {
			break
		}

		if packetTime.Before(scanStart) {
			continue
		}

		packet := gopacket.NewPacket(
			data,
			globalHandle.LinkType(),
			gopacket.DecodeOptions{
				Lazy:   true,
				NoCopy: true,
			},
		)

		ipLayer, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if !ok {
			if packet.ErrorLayer() != nil {
				decodeErrors++
			}
			continue
		}

		if !ipLayer.DstIP.Equal(ip4) {
			continue
		}

		if useDirectionFallback && isLocalOutboundPacket(
			packet,
			ipLayer,
			globalHandle.LinkType(),
			iface,
			ifaceIPs,
		) {
			continue
		}

		port, ok := udpDestinationPort(packet, ipLayer)
		if !ok {
			if packet.ErrorLayer() != nil {
				decodeErrors++
			}
			continue
		}

		matchedPackets++
		if port == 0 {
			continue
		}

		openPorts[port] = true
	}

	leaveErr := globalIPv4Conn.LeaveGroup(iface, multicastAddr)

	if decodeErrors > 0 {
		log.Printf(
			"扫描 %s: 捕获数据包 %d, 地址匹配且可解析 UDP 首部的数据包 %d, 解码异常 %d",
			ip4,
			capturedPackets,
			matchedPackets,
			decodeErrors,
		)
	}

	if leaveErr != nil {
		if readErr != nil {
			log.Printf("同时发生 PCAP 读取错误: %v", readErr)
		}

		return openPorts, &multicastLeaveError{
			ip:  append(net.IP(nil), ip4...),
			err: leaveErr,
		}
	}

	if readErr != nil {
		return openPorts, readErr
	}

	return openPorts, nil
}

func formatEstimatedDuration(seconds float64) string {
	switch {
	case seconds < 60:
		return fmt.Sprintf("%.1f 秒", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%.1f 分钟", seconds/60)
	case seconds < 86400:
		return fmt.Sprintf("%.2f 小时", seconds/3600)
	default:
		return fmt.Sprintf("%.2f 天", seconds/86400)
	}
}

func createOutputFile(dir string) (*os.File, string, error) {
	timestamp := time.Now().Format("2006-01-02_15-04-05")

	for suffix := 0; suffix < 1000; suffix++ {
		name := "IPTV-" + timestamp
		if suffix > 0 {
			name += fmt.Sprintf("-%d", suffix)
		}
		name += ".m3u"

		filename := filepath.Join(dir, name)
		file, err := os.OpenFile(
			filename,
			os.O_WRONLY|os.O_CREATE|os.O_EXCL,
			0644,
		)
		if err == nil {
			return file, filename, nil
		}

		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}

	return nil, "", errors.New("无法创建唯一的 M3U 文件名")
}

func writePlaylist(file *os.File, results []string) (retErr error) {
	defer func() {
		if err := file.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("关闭播放列表失败: %w", err)
		}
	}()

	writer := bufio.NewWriter(file)

	if _, err := writer.WriteString("#EXTM3U name=\"Beijing-IPTV\"\n"); err != nil {
		return fmt.Errorf("写入 M3U 文件头失败: %w", err)
	}

	for _, line := range results {
		if _, err := writer.WriteString(line); err != nil {
			return fmt.Errorf("写入频道失败: %w", err)
		}
	}

	if err := writer.Flush(); err != nil {
		return fmt.Errorf("刷新播放列表失败: %w", err)
	}

	return nil
}

func run() error {
	flag.Usage = func() {
		fmt.Printf(
			"推荐有线网络使用，用法: %s <起始IP> <结束IP> [扫描时长(毫秒, 默认2222, 小于666则恢复为默认值)]\n",
			os.Args[0],
		)
		fmt.Printf("示例: %s 239.3.1.1 239.3.1.254 1234\n", os.Args[0])
	}

	flag.Parse()
	args := flag.Args()

	if len(args) < 2 || len(args) > 3 {
		flag.Usage()
		return errors.New("参数数量错误")
	}

	startIP := net.ParseIP(args[0])
	endIP := net.ParseIP(args[1])

	if startIP == nil ||
		endIP == nil ||
		startIP.To4() == nil ||
		endIP.To4() == nil ||
		!startIP.To4().IsMulticast() ||
		!endIP.To4().IsMulticast() {
		return errors.New(
			"起始IP和结束IP必须是有效的 IPv4 多播地址（224.0.0.0到239.255.255.255）",
		)
	}

	startIP = startIP.To4()
	endIP = endIP.To4()

	startUint := ipToUint32(startIP)
	endUint := ipToUint32(endIP)

	if startUint > endUint {
		return errors.New("起始IP必须小于或等于结束IP")
	}

	scanDurationMs := defaultScanDurationMs
	if len(args) == 3 {
		dur, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return fmt.Errorf("扫描时长必须是有效的整数毫秒: %w", err)
		}

		if dur >= minScanDurationMs {
			maxDurationMs := int64((1<<63 - 1) / int64(time.Millisecond))
			if dur > maxDurationMs {
				return errors.New("扫描时长超出 time.Duration 可表示范围")
			}
			scanDurationMs = dur
		}
	}

	scanDuration := time.Duration(scanDurationMs) * time.Millisecond
	ipCount := uint64(endUint) - uint64(startUint) + 1
	estimatedSeconds := float64(ipCount) * scanDuration.Seconds()

	fmt.Println("\nhttps://github.com/qwerttvv/Beijing-IPTV")
	fmt.Printf("\n扫描 IP 数量: %d\n", ipCount)
	fmt.Printf("单个 IP 扫描时长: %d ms\n", scanDurationMs)
	fmt.Printf("预计扫描耗时: 约 %s\n\n", formatEstimatedDuration(estimatedSeconds))

	iface, err := chooseInterface()
	if err != nil {
		return err
	}

	ifaceIPs := extractIPv4s(iface)
	if len(ifaceIPs) == 0 {
		return errors.New("所选网卡没有可用的有效 IPv4 单播地址")
	}

	chosenDev, err := choosePcapDevice(iface, ifaceIPs)
	if err != nil {
		return err
	}

	udpConn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return fmt.Errorf("打开 UDP 连接失败: %w", err)
	}

	globalIPv4Conn = ipv4.NewPacketConn(udpConn)
	defer globalIPv4Conn.Close()

	inactiveHandle, err := pcap.NewInactiveHandle(chosenDev)
	if err != nil {
		return fmt.Errorf("创建 pcap 未激活句柄失败: %w", err)
	}
	defer inactiveHandle.CleanUp()

	if err := inactiveHandle.SetSnapLen(65535); err != nil {
		return fmt.Errorf("设置 pcap SnapLen 失败: %w", err)
	}

	if err := inactiveHandle.SetTimeout(pcapReadTimeout); err != nil {
		return fmt.Errorf("设置 pcap 读取超时失败: %w", err)
	}

	if err := inactiveHandle.SetBufferSize(pcapBufferSize); err != nil {
		return fmt.Errorf("设置 pcap 4 MiB 缓冲区失败: %w", err)
	}

	globalHandle, err = inactiveHandle.Activate()
	if err != nil {
		return fmt.Errorf("pcap 激活设备失败: %w", err)
	}
	defer globalHandle.Close()

	useDirectionFallback := false

	if runtime.GOOS == "windows" {
		useDirectionFallback = true

		log.Printf(
			"信息: Windows 下跳过 PCAP 原生入站方向过滤，将使用本机源 MAC/源 IPv4 排除出站数据包",
		)
	} else {
		if err := globalHandle.SetDirection(pcap.DirectionIn); err != nil {
			useDirectionFallback = true

			log.Printf(
				"警告: 当前 PCAP 后端不支持入站方向过滤，将使用本机源 MAC/源 IPv4 排除出站数据包: %v",
				err,
			)
		}
	}

	bpfFilter := buildBPFFilter(globalHandle.LinkType(), startUint, endUint)
	if useDirectionFallback {
		bpfFilter = buildOutboundFallbackFilter(bpfFilter, globalHandle.LinkType(), iface)
	}
	if err := globalHandle.SetBPFFilter(bpfFilter); err != nil {
		return fmt.Errorf("设置 BPF 过滤器失败: %w", err)
	}

	fmt.Printf("\n#EXTM3U name=\"Beijing-IPTV\"\n")
	var results []string

	statsBefore, statsBeforeErr := getPcapStats()
	if statsBeforeErr != nil {
		log.Printf("警告: 扫描前无法获取 PCAP 统计信息，将跳过丢包计数差值检查: %v", statsBeforeErr)
	}

	for ipUint := startUint; ; ipUint++ {
		curIP := uint32ToIP(ipUint)
		ports, err := scanIP(curIP, iface, ifaceIPs, useDirectionFallback, scanDuration)

		if err != nil {
			var captureErr *pcapReadError
			if errors.As(err, &captureErr) {
				return fmt.Errorf(
					"扫描 %s 时发生 PCAP 读取错误，已终止扫描，避免生成不完整列表: %w",
					curIP,
					err,
				)
			}

			var joinErr *multicastJoinError
			if errors.As(err, &joinErr) {
				return fmt.Errorf("扫描 %s 时无法加入多播组，已终止扫描: %w", curIP, err)
			}

			var leaveErr *multicastLeaveError
			if errors.As(err, &leaveErr) {
				return fmt.Errorf("扫描 %s 时无法离开多播组，已终止扫描: %w", curIP, err)
			}

			return fmt.Errorf(
				"扫描 %s 时发生未预期错误，已终止扫描，避免生成不完整列表: %w",
				curIP,
				err,
			)
		}

		sortedPorts := make([]int, 0, len(ports))
		for port := range ports {
			sortedPorts = append(sortedPorts, int(port))
		}
		sort.Ints(sortedPorts)

		for _, port := range sortedPorts {
			entry := fmt.Sprintf(
				"#EXTINF:-1,%s:%d\nrtp://%s:%d\n",
				curIP.String(),
				port,
				curIP.String(),
				port,
			)

			fmt.Print(entry)
			results = append(results, entry)
		}

		if ipUint == endUint {
			break
		}
	}

	statsAfter, statsAfterErr := getPcapStats()
	if statsAfterErr != nil {
		log.Printf("警告: 扫描后无法获取 PCAP 统计信息，无法完成丢包检查: %v", statsAfterErr)
	}

	if statsBeforeErr == nil && statsAfterErr == nil {
		droppedPackets := counterDelta(
			statsBefore.packetsDropped,
			statsAfter.packetsDropped,
		)
		droppedIfPackets := counterDelta(
			statsBefore.packetsIfDropped,
			statsAfter.packetsIfDropped,
		)

		if droppedPackets > 0 || droppedIfPackets > 0 {
			return &pcapDropError{
				packetsDropped:   droppedPackets,
				packetsIfDropped: droppedIfPackets,
			}
		}

	}

	if len(results) == 0 {
		fmt.Println("\n未扫描到任何 IPTV 频道。")
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("无法获取可执行文件路径: %w", err)
	}

	exeDir := filepath.Dir(exePath)
	file, filename, err := createOutputFile(exeDir)
	if err != nil {
		return fmt.Errorf("创建保存文件失败: %w", err)
	}

	if err := writePlaylist(file, results); err != nil {
		if rmErr := os.Remove(filename); rmErr != nil {
			log.Printf("警告: 删除不完整文件失败: %v", rmErr)
		}
		return fmt.Errorf("写入播放列表失败: %w", err)
	}

	fmt.Printf("\nIPTV列表已经保存到 %s\n", filename)
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
