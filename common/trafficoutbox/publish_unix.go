//go:build !windows

package trafficoutbox

import "os"

func publishBatch(old, new string) error { return os.Link(old, new) }

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
