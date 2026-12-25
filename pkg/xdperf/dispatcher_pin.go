package xdperf

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netns"
)

// loopbackIndex is the interface index of lo in every new network namespace.
const loopbackIndex = 1

// pinInDispatcher keeps prog in the kernel's XDP dispatcher until release is
// called or the process ends. A live-frame BPF_PROG_RUN adds its program to the
// dispatcher and drops it again at the end, unless the program is there already.
// Each change waits for an RCU grace period (about 10 ms) in which the
// caller sends nothing. An attached program stays in the dispatcher, so prog is
// attached to the loopback device of an unnamed network namespace, where it
// never sees a packet. Only this process refers to the namespace. The generic
// attach also makes every received skb on the host take the (empty) generic XDP
// path while it lasts; native mode is not available on lo.
func pinInDispatcher(prog *ebpf.Program) (release func(), err error) {
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("get the network namespace: %w", err)
	}
	defer orig.Close()
	ns, l, err := attachInNewNamespace(prog)
	// Also after an error: the thread may be in the new namespace already.
	if backErr := returnToNamespace(orig); backErr != nil {
		// Keep the thread locked: no other goroutine may run in the new namespace.
		err = errors.Join(err, fmt.Errorf("return to the network namespace: %w", backErr))
	} else {
		runtime.UnlockOSThread()
	}
	release = func() {
		if l != nil {
			_ = l.Close()
		}
		if ns.IsOpen() {
			_ = ns.Close()
		}
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// returnToNamespace moves the calling thread to ns unless it is there already;
// moving needs CAP_SYS_ADMIN even then.
func returnToNamespace(ns netns.NsHandle) error {
	if cur, err := netns.Get(); err == nil {
		defer cur.Close()
		if cur.Equal(ns) {
			return nil
		}
	}
	return netns.Set(ns)
}

// attachInNewNamespace moves the calling thread to a new network namespace and
// attaches prog to its loopback device.
func attachInNewNamespace(prog *ebpf.Program) (netns.NsHandle, link.Link, error) {
	ns, err := netns.New()
	if err != nil {
		return netns.None(), nil, fmt.Errorf("create a network namespace: %w", err)
	}
	l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: loopbackIndex, Flags: link.XDPGenericMode})
	if err != nil {
		return ns, nil, fmt.Errorf("attach to the loopback device of a new network namespace: %w", err)
	}
	return ns, l, nil
}
