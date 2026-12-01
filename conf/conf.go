package conf

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"
)

type Conf struct {
	TrafficDirectory string          `mapstructure:"-"`
	LogConfig        LogConfig       `mapstructure:"Log"`
	ApiConfig        ServerApiConfig `mapstructure:"Api"`
	PprofPort        int             `mapstructure:"PprofPort"`
}

type LogConfig struct {
	Level  string `mapstructure:"Level"`
	Output string `mapstructure:"Output"`
	Access string `mapstructure:"Access"`
}

type ServerApiConfig struct {
	ApiHost      string `mapstructure:"ApiHost"`
	ServerId     int    `mapstructure:"ServerID"`
	SecretKey    string `mapstructure:"SecretKey"`
	Timeout      int    `mapstructure:"Timeout"`
	ACMEEmail    string `mapstructure:"ACMEEmail"`
	ACMECADirURL string `mapstructure:"ACMECADirURL"`
}

type NodeApiConfig struct {
	ListenerID       string
	ListenerRevision int64
	APIHost          string `mapstructure:"ApiHost"`
	NodeID           int    `mapstructure:"NodeID"`
	SecretKey        string `mapstructure:"SecretKey"`
	NodeType         string `mapstructure:"NodeType"`
	Timeout          int    `mapstructure:"Timeout"`
	UseProtobuf      bool
}

func New() *Conf {
	return &Conf{
		LogConfig: LogConfig{
			Level:  "info",
			Output: "",
			Access: "none",
		},
	}
}

func (p *Conf) LoadFromPath(filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open config file error: %s", err)
	}
	defer f.Close()
	v := viper.New()
	v.SetConfigFile(filePath)
	if err := v.ReadInConfig(); err != nil {
		return fmt.Errorf("read config file error: %s", err)
	}
	p.TrafficDirectory = filepath.Join(filepath.Dir(filePath), "traffic-outbox")
	if err := v.Unmarshal(p); err != nil {
		return fmt.Errorf("unmarshal config error: %s", err)
	}
	return nil
}
