//go:build !unix

package config

func preserveFileGroup(string) (int, bool) {
	return 0, false
}

func restoreFileGroup(string, int) error {
	return nil
}
