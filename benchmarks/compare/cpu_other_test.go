//go:build !linux && !darwin

package compare

import "time"

func cpuTime() time.Duration { return -1 }
