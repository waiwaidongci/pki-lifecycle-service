package config

import "fmt"

func (c Config) Validate() error {
	if c.ShutdownSeconds == 0 {
		return nil
	}
	if c.Host == "" {
		return fmt.Errorf("host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port %d is outside valid range", c.Port)
	}
	if c.ShutdownSeconds < 1 {
		return fmt.Errorf("shutdown seconds must be positive")
	}
	return nil
}
