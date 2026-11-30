// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type TLSConfig struct {
	Verify bool   `mapstructure:"verify" yaml:"verify" json:"verify"`
	CA     string `mapstructure:"ca" yaml:"ca" json:"ca"`
	Cert   string `mapstructure:"cert" yaml:"cert" json:"cert"`
	Key    string `mapstructure:"key" yaml:"key" json:"key"`
}

func DefaultTLSConfig() TLSConfig {
	return TLSConfig{
		Verify: true,
		CA:     "",
		Cert:   "",
		Key:    "",
	}
}

func ParseTLSConfigFromOptions(options map[string]string) TLSConfig {
	config := DefaultTLSConfig()

	if verify, ok := options["tls_verify"]; ok {
		config.Verify = strings.ToLower(verify) != "false" && verify != "0"
	}

	if verify, ok := options["tls.verify"]; ok {
		config.Verify = strings.ToLower(verify) != "false" && verify != "0"
	}
	if ca := GetOptionOrEnv(options, "tls.ca", "", ""); ca != "" {
		config.CA = ca
	}
	if cert := GetOptionOrEnv(options, "tls.cert", "", ""); cert != "" {
		config.Cert = cert
	}
	if key := GetOptionOrEnv(options, "tls.key", "", ""); key != "" {
		config.Key = key
	}

	if config.CA == "" {
		config.CA = GetOptionOrEnv(options, "tls_ca", "", "")
	}
	if config.Cert == "" {
		config.Cert = GetOptionOrEnv(options, "tls_cert", "", "")
	}
	if config.Key == "" {
		config.Key = GetOptionOrEnv(options, "tls_key", "", "")
	}

	return config
}

func (tc TLSConfig) IsSecure() bool {
	return tc.Verify || (tc.CA != "" || tc.Cert != "" || tc.Key != "")
}

func (tc TLSConfig) HasCustomCerts() bool {
	return tc.CA != "" || (tc.Cert != "" && tc.Key != "")
}

func (tc TLSConfig) ValidateConfig() error {
	if tc.Cert != "" && tc.Key != "" {
		if _, err := os.Stat(tc.Cert); os.IsNotExist(err) {
			return fmt.Errorf("client certificate file not found: %s", tc.Cert)
		}
		if _, err := os.Stat(tc.Key); os.IsNotExist(err) {
			return fmt.Errorf("client key file not found: %s", tc.Key)
		}
	} else if tc.Cert != "" || tc.Key != "" {
		return fmt.Errorf("both tls.cert and tls.key must be specified for client certificate authentication")
	}

	if tc.CA != "" {
		if _, err := os.Stat(tc.CA); os.IsNotExist(err) {
			return fmt.Errorf("CA certificate file not found: %s", tc.CA)
		}
	}

	return nil
}

func (tc TLSConfig) CreateTLSConfig() (*tls.Config, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: !tc.Verify,
	}

	if tc.CA != "" {
		caCert, err := os.ReadFile(tc.CA)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate file %s: %w", tc.CA, err)
		}

		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA certificate from %s", tc.CA)
		}
		tlsConfig.RootCAs = caCertPool
	}

	if tc.Cert != "" && tc.Key != "" {
		cert, err := tls.LoadX509KeyPair(tc.Cert, tc.Key)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate from %s and %s: %w", tc.Cert, tc.Key, err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return tlsConfig, nil
}

func (tc TLSConfig) CreateHTTPClient() (*http.Client, error) {
	tlsConfig, err := tc.CreateTLSConfig()
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  false,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}, nil
}

func CreateConfiguredHTTPClient(options map[string]string, logPrefix string) (*http.Client, error) {
	tlsConfig := ParseTLSConfigFromOptions(options)
	if err := tlsConfig.ValidateConfig(); err != nil {
		return nil, fmt.Errorf("invalid TLS configuration: %w", err)
	}

	client, err := tlsConfig.CreateHTTPClient()
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	return client, nil
}

type RemoteProviderConfig struct {
	TLS      TLSConfig `yaml:"tls" json:"tls"`
	Endpoint string    `yaml:"endpoint" json:"endpoint"`
	Timeout  int       `yaml:"timeout" json:"timeout"`
}

func ParseRemoteProviderConfig(options map[string]string) RemoteProviderConfig {
	config := RemoteProviderConfig{
		TLS:     ParseTLSConfigFromOptions(options),
		Timeout: 30, // Default 30 second timeout
	}

	if endpoint, exists := options["endpoint"]; exists {
		config.Endpoint = endpoint
	}
	if timeout, exists := options["timeout"]; exists {
		if t, err := strconv.Atoi(timeout); err == nil && t > 0 {
			config.Timeout = t
		}
	}

	return config
}

func (r RemoteProviderConfig) CreateHTTPClient() (*http.Client, error) {
	tlsConfig, err := r.TLS.CreateTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(r.Timeout) * time.Second,
	}

	return client, nil
}

func (r RemoteProviderConfig) ValidateConfig() error {
	if err := r.TLS.ValidateConfig(); err != nil {
		return fmt.Errorf("TLS configuration error: %w", err)
	}

	if r.Endpoint == "" {
		return fmt.Errorf("endpoint is required for remote providers")
	}

	if r.Timeout <= 0 {
		return fmt.Errorf("timeout must be greater than 0")
	}

	return nil
}
