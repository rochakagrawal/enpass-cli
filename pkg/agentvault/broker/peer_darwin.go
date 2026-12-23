//go:build darwin

package broker

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func peerFromConn(conn *net.UnixConn) (Peer, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var peer Peer
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			peerErr = fmt.Errorf("read peer credentials: %w", err)
			return
		}
		peer.UID = cred.Uid
		if cred.Ngroups > 0 {
			peer.GID = cred.Groups[0]
		}
		pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil {
			peerErr = fmt.Errorf("read peer pid: %w", err)
			return
		}
		peer.PID = pid
	}); err != nil {
		return Peer{}, err
	}
	if peerErr != nil {
		return Peer{}, peerErr
	}
	return peer, nil
}
