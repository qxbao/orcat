package utils

import (
	"fmt"
	"slices"
	"time"
)

type Config struct {
	Host        *string
	Port        *int
	Method      *string
	Nthread     *int
	SNI         *string
	OriginHost  *string
	Interval    *time.Duration
	MaxDuration *time.Duration
	UseTLS      *bool
	SkipTLS     *bool
	DialTimeout *time.Duration
}

func NewConfig(
	host *string,
	port *int,
	method *string,
	originHost *string,
	sni *string,
	interval *time.Duration,
	max *time.Duration,
	useTLS *bool,
	skipTLS *bool,
	dialTimeout *time.Duration,
	nthread *int,
) *Config {
	if *originHost == "" {
		*originHost = *host
	}

	if *sni == "" {
		*sni = *host
	}

	if nthread == nil {
		nthread = new(int)
		*nthread = 1000
	}

	if err := validateConfigParams(host, port, method); err != nil {
		panic(err)
	}

	return &Config{
		Host:        host,
		Port:        port,
		Method:      method,
		OriginHost:  originHost,
		SNI:         sni,
		Interval:    interval,
		MaxDuration: max,
		UseTLS:      useTLS,
		SkipTLS:     skipTLS,
		DialTimeout: dialTimeout,
		Nthread:     nthread,
	}
}

var acceptedMethods = []string{"slowloris", "http-flood", "udp-flood"}

func validateConfigParams(
	host *string,
	port *int,
	method *string,
) error {
	if *host == "" || *port == -1 || *method == "" {
		return fmt.Errorf("invalid config: host, port, and method must be specified")
	}

	if !slices.Contains(acceptedMethods, *method) {
		return fmt.Errorf("invalid config: method must be one of %v", acceptedMethods)
	}

	return nil
}

func (c *Config) GetAddr() string {
	return fmt.Sprintf("%s:%d", *c.Host, *c.Port)
}
