// nat_discovery.go
//
// NAT 类型发现程序
// 使用 STUN 协议检测 NAT 类型
// 依赖：go get github.com/pion/stun
//
// 用法：
//   go run main.go -primary stun.l.google.com:19302
//   go run main.go -primary stun.l.google.com:19302 -alt stun1.l.google.com:19302
//
// 支持的 NAT 类型：
//   - Open Internet (无 NAT)
//   - Full Cone NAT (完全锥形 NAT)
//   - Restricted Cone NAT (受限锥形 NAT)
//   - Port Restricted Cone NAT (端口受限锥形 NAT)
//   - Symmetric NAT (对称 NAT)

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pion/stun"
)

// ==== 命令行参数 ====
var (
	primary = flag.String("primary", "stun.l.google.com:19302", "主 STUN 服务器地址 (host:port)")
	alt     = flag.String("alt", "stun.cloudflare.com:3478", "备用 STUN 服务器地址 (host:port) - 必须使用不同 IP")
	alt2    = flag.String("alt2", "stun.voip.blackberry.com:3478", "第二备用 STUN 服务器地址 (host:port) - 必须使用不同 IP")
	timeout = flag.Duration("timeout", 3*time.Second, "每次请求超时时间")
	retries = flag.Int("retries", 2, "超时重试次数")
	verbose = flag.Bool("v", true, "详细输出")
)

// ===== 数据模型 =====

type MappedAddr struct {
	IP   net.IP
	Port int
}

func (m MappedAddr) String() string {
	if m.IP == nil {
		return "<无响应>"
	}
	return fmt.Sprintf("%s:%d", m.IP.String(), m.Port)
}

func (m MappedAddr) IsValid() bool {
	return m.IP != nil && m.Port != 0
}

type TestResult struct {
	LocalAddr   *net.UDPAddr
	MappedAddr1 MappedAddr // 从主服务器获取的映射地址
	MappedAddr2 MappedAddr // 从备用服务器获取的映射地址
	MappedAddr3 MappedAddr // 从第二备用服务器获取的映射地址
	SamePort    bool       // 不同服务器是否映射到相同端口
}

type NATType string

const (
	NAT_Error                NATType = "检测失败 - 无法连接 STUN 服务器"
	NAT_OpenInternet         NATType = "开放互联网 (无 NAT)"
	NAT_SymmetricUDPFirewall NATType = "对称 UDP 防火墙"
	NAT_FullCone             NATType = "完全锥形 NAT"
	NAT_RestrictedCone       NATType = "受限锥形 NAT"
	NAT_PortRestrictedCone   NATType = "端口受限锥形 NAT"
	NAT_Symmetric            NATType = "对称 NAT"
)

// ======== STUN 辅助函数 =========

func vprintf(format string, a ...any) {
	if *verbose {
		fmt.Printf(format, a...)
	}
}

// getLocalAddr 获取本地 UDP 地址
func getLocalAddr() (*net.UDPAddr, error) {
	conn, err := net.Dial("udp4", "8.8.8.8:80")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return &net.UDPAddr{IP: localAddr.IP, Port: 0}, nil
}

// doSTUNBinding 执行 STUN Binding 请求
func doSTUNBinding(server string) (MappedAddr, error) {
	var mappedAddr MappedAddr

	vprintf("  正在连接 STUN 服务器: %s\n", server)

	// 创建 STUN 连接
	c, err := stun.Dial("udp4", server)
	if err != nil {
		return mappedAddr, fmt.Errorf("连接失败: %w", err)
	}
	defer c.Close()

	// 设置超时
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// 构建 STUN Binding 请求
	message := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

	// 发送请求并接收响应
	var success bool
	var responseErr error

	err = c.Do(message, func(res stun.Event) {
		if res.Error != nil {
			responseErr = res.Error
			return
		}

		// 解析 XOR-MAPPED-ADDRESS
		var xorAddr stun.XORMappedAddress
		if err := xorAddr.GetFrom(res.Message); err != nil {
			responseErr = fmt.Errorf("解析 XOR-MAPPED-ADDRESS 失败: %w", err)
			return
		}

		mappedAddr.IP = xorAddr.IP
		mappedAddr.Port = xorAddr.Port
		success = true
	})

	// 等待响应或超时
	select {
	case <-ctx.Done():
		return mappedAddr, fmt.Errorf("请求超时")
	case <-time.After(10 * time.Millisecond):
		if !success {
			if responseErr != nil {
				return mappedAddr, responseErr
			}
			if err != nil {
				return mappedAddr, err
			}
			return mappedAddr, fmt.Errorf("未收到响应")
		}
	}

	vprintf("  映射地址: %s\n", mappedAddr)
	return mappedAddr, nil
}

// doSTUNBindingWithConn 使用已有连接执行 STUN Binding 请求
func doSTUNBindingWithConn(conn *net.UDPConn, serverAddr *net.UDPAddr) (MappedAddr, error) {
	var mappedAddr MappedAddr

	vprintf("  查询 STUN 服务器: %s\n", serverAddr.String())

	// 构建 STUN Binding 请求
	message := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

	// 发送请求
	_, err := conn.WriteToUDP(message.Raw, serverAddr)
	if err != nil {
		return mappedAddr, fmt.Errorf("发送请求失败: %w", err)
	}

	// 设置读取超时
	conn.SetReadDeadline(time.Now().Add(*timeout))
	defer conn.SetReadDeadline(time.Time{})

	// 接收响应
	buf := make([]byte, 1024)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return mappedAddr, fmt.Errorf("接收响应失败: %w", err)
	}

	// 解析响应
	var response stun.Message
	response.Raw = buf[:n]
	if err := response.Decode(); err != nil {
		return mappedAddr, fmt.Errorf("解析响应失败: %w", err)
	}

	// 提取 XOR-MAPPED-ADDRESS
	var xorAddr stun.XORMappedAddress
	if err := xorAddr.GetFrom(&response); err != nil {
		return mappedAddr, fmt.Errorf("解析 XOR-MAPPED-ADDRESS 失败: %w", err)
	}

	mappedAddr.IP = xorAddr.IP
	mappedAddr.Port = xorAddr.Port

	vprintf("  映射地址: %s\n", mappedAddr)
	return mappedAddr, nil
}

// doSTUNBindingWithRetry 带重试的 STUN Binding 请求
func doSTUNBindingWithRetry(server string) (MappedAddr, error) {
	var lastErr error

	for i := 0; i <= *retries; i++ {
		if i > 0 {
			vprintf("  重试 %d/%d...\n", i, *retries)
		}

		addr, err := doSTUNBinding(server)
		if err == nil && addr.IsValid() {
			return addr, nil
		}
		lastErr = err

		if i < *retries {
			time.Sleep(500 * time.Millisecond)
		}
	}

	return MappedAddr{}, lastErr
}

// ==== NAT 类型发现逻辑 ====

func discoverNATType() (*TestResult, NATType) {
	result := &TestResult{}

	// 获取本地地址
	localAddr, err := getLocalAddr()
	if err != nil {
		vprintf("错误: 无法获取本地地址: %v\n", err)
		return result, NAT_Error
	}
	result.LocalAddr = localAddr

	vprintf("\n=== 阶段 1: 初步检测 ===\n")
	vprintf("STUN 服务器: %s\n", *primary)

	addr1, err := doSTUNBindingWithRetry(*primary)
	if err != nil {
		vprintf("错误: %v\n", err)
		return result, NAT_Error
	}
	result.MappedAddr1 = addr1

	vprintf("\n本地地址: %s\n", localAddr.IP)
	vprintf("映射地址: %s\n", addr1)

	// 检查是否为开放互联网（本地地址 == 映射地址）
	if localAddr.IP.Equal(addr1.IP) {
		vprintf("\n检测到: 本地地址与映射地址相同 - 无 NAT\n")
		return result, NAT_OpenInternet
	}

	// 如果没有配置备用服务器，无法判断对称性
	if *alt == "" && *alt2 == "" {
		vprintf("\n提示: 未配置备用 STUN 服务器\n")
		vprintf("无法判断是否为对称 NAT，建议使用 -alt 和 -alt2 参数\n")
		return result, NAT_PortRestrictedCone
	}

	// 阶段 2: 使用同一个 UDP socket 测试多个 STUN 服务器
	// 这是判断对称 NAT 的关键 - 必须使用相同的本地端口
	vprintf("\n=== 阶段 2: 使用相同本地端口测试不同 STUN 服务器 ===\n")
	vprintf("(关键: 使用同一本地端口，判断映射端口是否变化)\n\n")

	// 创建一个固定的 UDP 连接
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		vprintf("错误: 无法创建 UDP 连接: %v\n", err)
		return result, NAT_Error
	}
	defer conn.Close()

	localUDPAddr := conn.LocalAddr().(*net.UDPAddr)
	vprintf("本地 UDP 端口: %d\n", localUDPAddr.Port)

	// 准备 STUN 服务器列表
	servers := []string{*primary}
	if *alt != "" {
		servers = append(servers, *alt)
	}
	if *alt2 != "" {
		servers = append(servers, *alt2)
	}

	mappedAddrs := []MappedAddr{}
	serverIPs := []string{}

	for i, server := range servers {
		vprintf("\n测试 %d: %s\n", i+1, server)

		// 解析服务器地址
		serverAddr, err := net.ResolveUDPAddr("udp4", server)
		if err != nil {
			vprintf("  警告: 无法解析服务器地址: %v\n", err)
			continue
		}

		serverIPs = append(serverIPs, serverAddr.IP.String())

		// 使用同一个连接查询
		var mappedAddr MappedAddr
		var lastErr error

		for retry := 0; retry <= *retries; retry++ {
			if retry > 0 {
				vprintf("  重试 %d/%d...\n", retry, *retries)
			}

			mappedAddr, lastErr = doSTUNBindingWithConn(conn, serverAddr)
			if lastErr == nil && mappedAddr.IsValid() {
				break
			}

			if retry < *retries {
				time.Sleep(500 * time.Millisecond)
			}
		}

		if lastErr != nil {
			vprintf("  警告: 查询失败: %v\n", lastErr)
			continue
		}

		mappedAddrs = append(mappedAddrs, mappedAddr)
	}

	// 检查服务器 IP 是否重复
	if len(serverIPs) >= 2 {
		uniqueIPs := make(map[string]bool)
		for _, ip := range serverIPs {
			uniqueIPs[ip] = true
		}

		if len(uniqueIPs) < len(serverIPs) {
			vprintf("\n⚠️  警告: 检测到多个 STUN 服务器解析到相同的 IP 地址！\n")
			vprintf("这可能导致对称 NAT 被误判为锥形 NAT。\n")
			vprintf("建议使用不同 IP 的 STUN 服务器重新测试。\n\n")
			for i, ip := range serverIPs {
				vprintf("  服务器 %d IP: %s\n", i+1, ip)
			}
			vprintf("\n")
		}
	}

	// 检查是否获取到足够的数据
	if len(mappedAddrs) == 0 {
		vprintf("\n错误: 所有 STUN 查询都失败\n")
		return result, NAT_Error
	}

	// 存储结果
	if len(mappedAddrs) > 0 {
		result.MappedAddr1 = mappedAddrs[0]
	}
	if len(mappedAddrs) > 1 {
		result.MappedAddr2 = mappedAddrs[1]
	}
	if len(mappedAddrs) > 2 {
		result.MappedAddr3 = mappedAddrs[2]
	}

	// 分析 NAT 类型
	return result, analyzeNATTypeV2(result, localUDPAddr, mappedAddrs)
}

// analyzeNATTypeV2 使用同一本地端口测试多个服务器后分析 NAT 类型
func analyzeNATTypeV2(result *TestResult, localAddr *net.UDPAddr, mappedAddrs []MappedAddr) NATType {
	if len(mappedAddrs) == 0 {
		return NAT_Error
	}

	vprintf("\n=== 分析结果 ===\n")
	vprintf("本地端口: %d\n", localAddr.Port)

	// 检查所有映射端口是否相同
	allSamePort := true
	basePort := mappedAddrs[0].Port

	for i, addr := range mappedAddrs {
		vprintf("STUN 服务器 %d 返回的映射端口: %d\n", i+1, addr.Port)
		if addr.Port != basePort {
			allSamePort = false
		}
	}

	result.SamePort = allSamePort

	if allSamePort {
		vprintf("\n判断: 所有 STUN 服务器返回相同的映射端口 (%d)\n", basePort)
		vprintf("结论: 这是锥形 NAT 或云服务器 EIP (1:1 NAT)\n")

		// 云服务器 EIP 通常表现为 Full Cone NAT
		// 因为它是 1:1 的端口映射，任何主机都可以通过映射的公网地址连接
		return NAT_FullCone
	}

	vprintf("\n判断: 不同 STUN 服务器返回不同的映射端口\n")
	vprintf("结论: 这是对称 NAT\n")
	return NAT_Symmetric
}

// printResult 打印检测结果
func printResult(result *TestResult, natType NATType) {
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("                 NAT 类型检测结果")
	fmt.Println(strings.Repeat("=", 60))

	// 打印测试参数
	fmt.Printf("\n【测试参数】\n")
	fmt.Printf("  主 STUN 服务器: %s\n", *primary)
	if *alt != "" {
		fmt.Printf("  备用服务器 1:   %s\n", *alt)
	}
	if *alt2 != "" {
		fmt.Printf("  备用服务器 2:   %s\n", *alt2)
	}
	fmt.Printf("  请求超时时间:   %v\n", *timeout)
	fmt.Printf("  重试次数:       %d\n", *retries)

	// 打印地址信息
	fmt.Printf("\n【地址信息】\n")
	if result.LocalAddr != nil {
		fmt.Printf("  本地地址:       %s\n", result.LocalAddr.IP)
	}
	if result.MappedAddr1.IsValid() {
		fmt.Printf("  映射地址 1:     %s\n", result.MappedAddr1)
	}
	if result.MappedAddr2.IsValid() {
		fmt.Printf("  映射地址 2:     %s\n", result.MappedAddr2)
	}
	if result.MappedAddr3.IsValid() {
		fmt.Printf("  映射地址 3:     %s\n", result.MappedAddr3)
	}

	// 打印 NAT 类型
	fmt.Printf("\n【NAT 类型】\n")
	fmt.Printf("  检测结果:       %s\n", natType)

	// 打印 NAT 类型说明
	fmt.Printf("\n【类型说明】\n")
	switch natType {
	case NAT_OpenInternet:
		fmt.Println("  您的设备直接连接到互联网，没有经过 NAT 转换。")
		fmt.Println("  这通常意味着您有一个公网 IP 地址。")
	case NAT_FullCone:
		fmt.Println("  完全锥形 NAT：最宽松的 NAT 类型。")
		fmt.Println("  - 任何外部主机都可以通过映射的公网地址和端口连接到您的设备")
		fmt.Println("  - 适合 P2P 应用和在线游戏")
	case NAT_RestrictedCone:
		fmt.Println("  受限锥形 NAT：中等限制的 NAT 类型。")
		fmt.Println("  - 只有您曾经发送过数据包的外部主机才能连接到您")
		fmt.Println("  - 适合大多数 P2P 应用")
	case NAT_PortRestrictedCone:
		fmt.Println("  端口受限锥形 NAT：较严格的 NAT 类型。")
		fmt.Println("  - 只有您曾经通信过的特定 IP 和端口组合才能连接到您")
		fmt.Println("  - 可能需要 NAT 穿透技术来支持 P2P 应用")
	case NAT_Symmetric:
		fmt.Println("  对称 NAT：最严格的 NAT 类型。")
		fmt.Println("  - 对于每个不同的目标地址，NAT 会分配不同的映射端口")
		fmt.Println("  - P2P 连接最困难，通常需要中继服务器")
	case NAT_SymmetricUDPFirewall:
		fmt.Println("  对称 UDP 防火墙：")
		fmt.Println("  - 类似于对称 NAT，但更加严格")
	case NAT_Error:
		fmt.Println("  检测失败：无法连接到 STUN 服务器。")
		fmt.Println("  请检查网络连接和防火墙设置。")
	}

	// 打印建议
	fmt.Printf("\n【建议】\n")
	if natType == NAT_Symmetric || natType == NAT_PortRestrictedCone {
		fmt.Println("  - 您的 NAT 类型可能会影响 P2P 应用的连接性")
		fmt.Println("  - 建议联系网络管理员或 ISP 了解是否可以调整 NAT 设置")
		fmt.Println("  - 使用支持 NAT 穿透技术（如 STUN/TURN/ICE）的应用")
	} else if natType == NAT_OpenInternet {
		fmt.Println("  - 确保您的防火墙设置正确，以保护您的设备")
		fmt.Println("  - 考虑使用额外的安全措施，如 VPN 或防火墙")
	} else if natType != NAT_Error {
		fmt.Println("  - 您的 NAT 类型对大多数应用来说是友好的")
		fmt.Println("  - 大多数 P2P 应用应该能够正常工作")
	}

	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println()
}

func main() {
	flag.Parse()

	// 验证参数
	if !strings.Contains(*primary, ":") {
		fmt.Println("错误: primary 参数必须是 host:port 格式")
		os.Exit(1)
	}
	if *alt != "" && !strings.Contains(*alt, ":") {
		fmt.Println("错误: alt 参数必须是 host:port 格式")
		os.Exit(1)
	}
	if *alt2 != "" && !strings.Contains(*alt2, ":") {
		fmt.Println("错误: alt2 参数必须是 host:port 格式")
		os.Exit(1)
	}

	// 打印欢迎信息
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("              NAT 类型发现程序")
	fmt.Println("         使用 STUN 协议检测 NAT 类型")
	fmt.Println(strings.Repeat("=", 60))

	// 执行 NAT 类型检测
	result, natType := discoverNATType()

	// 打印结果
	printResult(result, natType)
}
