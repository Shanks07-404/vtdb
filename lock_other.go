//go:build !unix

package vtdb

import "os"

func lockFile(*os.File) (func() error, error) { return func() error { return nil }, nil }
func syncDir(string) error                    { return nil }
