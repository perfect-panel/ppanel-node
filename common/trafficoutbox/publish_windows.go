package trafficoutbox

import "golang.org/x/sys/windows"

// A Windows directory handle cannot be flushed like a regular file. Publish
// the already-synced file with a write-through, no-replace move instead.
func publishBatch(old, new string) error {
	from, err := windows.UTF16PtrFromString(old)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(new)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}

func syncDir(string) error { return nil }
