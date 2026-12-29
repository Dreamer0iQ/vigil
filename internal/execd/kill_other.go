//go:build !unix

package execd

import "errors"

const (
	sigStopNum = 19
	sigContNum = 18
	sigKillNum = 9
)

func defaultSignalPID(_ int, _ int) error {
	return errors.New("process signals unsupported on this platform")
}
