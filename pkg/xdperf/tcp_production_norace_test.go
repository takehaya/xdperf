//go:build !race

package xdperf

// The maps use about 466 MiB, including the 16 MiB ring. The batch adds
// 448 MiB of values and 8 MiB of keys (2^21 entries at 224 and 4 bytes).
// Leave the remaining 614 MiB for encoding and runtime overhead.
const tcpMapHeadroomMiB = 1536
