//go:build unix

package fileutil

import "os"

// syncDir syncs directory dir: a rename in it is on disk once it returns
// nil. A variable for the tests.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
