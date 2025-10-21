package slowloris

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/qxbao/orcat/utils"
)

func TestCalculateInterval(t *testing.T) {
	baseInterval := 5 * time.Second

	tests := []struct {
		name       string
		chunkCount int
		minExpect  time.Duration
		maxExpect  time.Duration
	}{
		{
			name:       "Initial chunk (0)",
			chunkCount: 0,
			minExpect:  time.Duration(float64(baseInterval) * 0.7),
			maxExpect:  time.Duration(float64(baseInterval) * 1.3),
		},
		{
			name:       "Few chunks (5)",
			chunkCount: 5,
			minExpect:  time.Duration(float64(baseInterval) * 0.7),
			maxExpect:  time.Duration(float64(baseInterval) * 1.6),
		},
		{
			name:       "Many chunks (100)",
			chunkCount: 100,
			minExpect:  time.Duration(float64(baseInterval) * 1.0),
			maxExpect:  time.Duration(float64(baseInterval) * 2.6),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 10; i++ {
				interval := calculateInterval(baseInterval, tt.chunkCount)
				if interval < tt.minExpect || interval > tt.maxExpect {
					t.Errorf("calculateInterval(%v, %d) = %v, want between %v and %v",
						baseInterval, tt.chunkCount, interval, tt.minExpect, tt.maxExpect)
				}
			}
		})
	}
}

func TestCalculateIntervalMinimum(t *testing.T) {
	baseInterval := 10 * time.Second
	minInterval := baseInterval / 2

	for chunkCount := 0; chunkCount < 200; chunkCount += 10 {
		interval := calculateInterval(baseInterval, chunkCount)
		if interval < minInterval {
			t.Errorf("calculateInterval(%v, %d) = %v, should not be less than minimum %v",
				baseInterval, chunkCount, interval, minInterval)
		}
	}
}

func TestCalculateIntervalGrowthCap(t *testing.T) {
	baseInterval := 5 * time.Second
	maxPossible := time.Duration(float64(baseInterval) * 2.0 * 1.3)

	for chunkCount := 100; chunkCount < 1000; chunkCount += 100 {
		interval := calculateInterval(baseInterval, chunkCount)
		if interval > maxPossible {
			t.Errorf("calculateInterval(%v, %d) = %v, exceeds maximum possible %v",
				baseInterval, chunkCount, interval, maxPossible)
		}
	}
}

func mockServer(t *testing.T, useTLS bool) (net.Listener, string, func()) {
	var listener net.Listener
	var err error

	if useTLS {
		cert, certErr := tls.X509KeyPair([]byte(testCert), []byte(testKey))
		if certErr != nil {
			t.Fatalf("Failed to create certificate: %v", certErr)
		}
		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
		listener, err = tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	} else {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
	}

	if err != nil {
		t.Fatalf("Failed to start mock server: %v", err)
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handleMockConnection(conn)
		}
	}()

	cleanup := func() {
		listener.Close()
	}

	return listener, listener.Addr().String(), cleanup
}

func handleMockConnection(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)

	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}

	time.Sleep(30 * time.Second)
}

func TestProbeResultStates(t *testing.T) {
	_, addr, cleanup := mockServer(t, false)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	interval := 100 * time.Millisecond
	maxDuration := 1 * time.Second
	dialTimeout := 2 * time.Second
	nThread := 1
	useTLS := false
	skipTLS := false
	sni := ""

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var res probeResult
	var mu sync.Mutex

	attack.runProbe(ctx, 1, &res, &mu)

	mu.Lock()
	defer mu.Unlock()

	if res.state == statePending {
		t.Error("Probe should have changed from PENDING state")
	}

	if res.state == stateActive || res.state == stateTimeout {
		if res.chunks < 1 {
			t.Error("Active probe should have sent at least 1 chunk")
		}
	}

	if res.duration == 0 {
		t.Error("Probe duration should be recorded")
	}
}

func TestProbeDialError(t *testing.T) {
	host := "127.0.0.1"
	port := 99999
	interval := 100 * time.Millisecond
	maxDuration := 1 * time.Second
	dialTimeout := 500 * time.Millisecond
	nThread := 1
	useTLS := false
	skipTLS := false
	sni := ""

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	ctx := context.Background()
	var res probeResult
	var mu sync.Mutex

	attack.runProbe(ctx, 1, &res, &mu)

	mu.Lock()
	defer mu.Unlock()

	if res.state != stateError {
		t.Errorf("Expected state ERROR, got %v", res.state)
	}

	if res.err == "" {
		t.Error("Error message should be populated")
	}
}

func TestProbeTLSConnection(t *testing.T) {
	_, addr, cleanup := mockServer(t, true)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	interval := 100 * time.Millisecond
	maxDuration := 500 * time.Millisecond
	dialTimeout := 2 * time.Second
	nThread := 1
	useTLS := true
	skipTLS := true
	sni := host

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var res probeResult
	var mu sync.Mutex

	attack.runProbe(ctx, 1, &res, &mu)

	mu.Lock()
	defer mu.Unlock()

	if res.state == stateError && res.err != "" {
		t.Errorf("TLS connection failed: %v", res.err)
	}
}

func TestProbeTimeout(t *testing.T) {
	_, addr, cleanup := mockServer(t, false)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	interval := 50 * time.Millisecond
	maxDuration := 300 * time.Millisecond
	dialTimeout := 2 * time.Second
	nThread := 1
	useTLS := false
	skipTLS := false
	sni := ""

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	ctx := context.Background()
	var res probeResult
	var mu sync.Mutex

	start := time.Now()
	attack.runProbe(ctx, 1, &res, &mu)
	elapsed := time.Since(start)

	mu.Lock()
	defer mu.Unlock()

	if res.state != stateTimeout {
		t.Errorf("Expected state TIMEOUT, got %v", res.state)
	}

	if elapsed > maxDuration+1*time.Second {
		t.Errorf("Probe ran too long: %v (max: %v)", elapsed, maxDuration)
	}
}

func TestConcurrentProbesSafety(t *testing.T) {
	_, addr, cleanup := mockServer(t, false)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	interval := 50 * time.Millisecond
	maxDuration := 500 * time.Millisecond
	dialTimeout := 2 * time.Second
	nThread := 10
	useTLS := false
	skipTLS := false
	sni := ""

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	ctx := context.Background()
	results := make([]probeResult, 10)
	mutexes := make([]sync.Mutex, 10)
	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			attack.runProbe(ctx, id, &results[id], &mutexes[id])
		}(i)
	}

	wg.Wait()

	for i, res := range results {
		mutexes[i].Lock()
		if res.state == statePending {
			t.Errorf("Probe %d did not complete", i)
		}
		mutexes[i].Unlock()
	}
}

func TestNew(t *testing.T) {
	interval := 5 * time.Second
	maxDuration := 60 * time.Second
	dialTimeout := 10 * time.Second
	nThread := 100
	useTLS := true
	skipTLS := true
	host := "example.com"
	port := 443
	sni := "example.com"

	config := &utils.Config{
		Host:        &host,
		Port:        &port,
		Interval:    &interval,
		MaxDuration: &maxDuration,
		DialTimeout: &dialTimeout,
		Nthread:     &nThread,
		UseTLS:      &useTLS,
		SkipTLS:     &skipTLS,
		SNI:         &sni,
		OriginHost:  &host,
	}

	attack := New(config)

	if attack == nil {
		t.Fatal("New() returned nil")
	}

	if attack.Name != "Slowloris" {
		t.Errorf("Expected name 'Slowloris', got '%s'", attack.Name)
	}

	if attack.Version != "1.0" {
		t.Errorf("Expected version '1.0', got '%s'", attack.Version)
	}

	if attack.logger == nil {
		t.Error("Logger should be initialized")
	}
}

const testCert = `-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTE3MTAyMDE5NDMwNloXDTE4MTAyMDE5NDMwNlow
EjEQMA4GA1UEChMHQWNtZSBDbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD0d
7VNhbWvZLWPuj/RtHFjvtJBEwOkhbN/BnnE8rnZR8+sbwnc/KhCk3FhnpHZnQz7B
5aETbbIgmuvewdjvSBSjYzBhMA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggr
BgEFBQcDATAPBgNVHRMBAf8EBTADAQH/MCkGA1UdEQQiMCCCDmxvY2FsaG9zdDo1
NDUzgg4xMjcuMC4wLjE6NTQ1MzAKBggqhkjOPQQDAgNIADBFAiEA2zpJEPQyz6/l
Wf86aX6PepsntZv2GYlA5UpabfT2EZICICpJ5h/iI+i341gBmLiAFQOyTDT+/wQc
6MF9+Yw1Yy0t
-----END CERTIFICATE-----`

const testKey = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49
AwEHoUQDQgAEPR3tU2Fta9ktY+6P9G0cWO+0kETA6SFs38GecTyudlHz6xvCdz8q
EKTcWGekdmdDPsHloRNtsiCa697B2O9IFA==
-----END EC PRIVATE KEY-----`
