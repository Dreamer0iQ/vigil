//go:build !unix

package policy

// lockFileExclusive is a no-op fallback on non-Unix platforms (in-process mutex still serializes).
func lockFileExclusive(_ string) (func(), error) {
	return func() {}, nil
}
