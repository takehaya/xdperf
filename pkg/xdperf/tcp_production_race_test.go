//go:build race

package xdperf

// The race detector also needs shadow memory for the full Go batch.
const tcpMapHeadroomMiB = 4096
