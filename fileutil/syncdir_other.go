//go:build !unix

package fileutil

// syncDir does nothing where a directory cannot be synced (Windows).
var syncDir = func(string) error { return nil }
