package netns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
)

type LinkType string

const (
	LinkTypeVeth   LinkType = "veth"
	LinkTypeNetkit LinkType = "netkit" // TODO: implement later
)

// Options configures how the veth pair and peer netns are created.
type Options struct {
	// Interface names; if empty, random names will be generated.
	HostIfName string // always stays in root netns
	PeerIfName string // may be moved into PeerNetns

	// CIDR strings, e.g. "10.0.0.1/24".
	// These are optional; if empty, no IP is assigned.
	HostIPCIDR string
	PeerIPCIDR string

	// Name of peer network namespace for ip-netns.
	// "" means keep the peer side in root netns as well.
	PeerNetns string

	// If true and PeerNetns != "", create PeerNetns if it doesn't exist.
	EnsurePeerNetns bool

	// If true, delete PeerNetns on Cleanup but only if this VethPair created it.
	DeletePeerNetnsOnCleanup bool

	// Link type (currently only LinkTypeVeth is implemented).
	Type LinkType
}

// VethPair describes the created link and allows cleanup.
// One end is always in the root network namespace (HostIfName).
type VethPair struct {
	HostIfName string
	PeerIfName string

	HostIPCIDR string
	PeerIPCIDR string

	PeerNetns string
	Type      LinkType

	created               bool
	peerNetnsCreated      bool
	deletePeerNetnsOnDone bool

	forwardRulesAdded bool
}

// NewVethPair creates a veth pair, optionally a peer netns, and configures IPs.
// On success, you usually want: defer vp.Cleanup(ctx).
func NewVethPair(ctx context.Context, opts Options) (*VethPair, error) {
	if opts.Type == "" {
		opts.Type = LinkTypeVeth
	}
	if opts.Type != LinkTypeVeth {
		return nil, fmt.Errorf("link type %q not implemented yet", opts.Type)
	}

	if opts.HostIfName == "" {
		// host side always in root ns
		opts.HostIfName = genIfName("vh-") // e.g., "vh-a1b2c3d4e"
	}
	if opts.PeerIfName == "" {
		// peer side may be moved into netns
		opts.PeerIfName = genIfName("vp-") // e.g., "vp-9f0e1c2b3"
	}

	peerNs := normalizeNetns(opts.PeerNetns)

	v := &VethPair{
		HostIfName:            opts.HostIfName,
		PeerIfName:            opts.PeerIfName,
		HostIPCIDR:            opts.HostIPCIDR,
		PeerIPCIDR:            opts.PeerIPCIDR,
		PeerNetns:             peerNs,
		Type:                  opts.Type,
		deletePeerNetnsOnDone: opts.DeletePeerNetnsOnCleanup,
	}

	// 0. Ensure peer netns (if requested).
	if opts.EnsurePeerNetns && peerNs != "" {
		created, err := ensureNetns(ctx, peerNs)
		if err != nil {
			return nil, fmt.Errorf("ensure peer netns %q: %w", peerNs, err)
		}
		v.peerNetnsCreated = created
	}

	// 1. Create the veth pair in the root namespace.
	if err := runIP(ctx, "", "link", "add", v.HostIfName, "type", "veth", "peer", "name", v.PeerIfName); err != nil {
		_ = v.cleanupNetnsOnly(ctx)
		return nil, fmt.Errorf("create veth pair: %w", err)
	}
	v.created = true

	cleanupOnErr := func(err error) (*VethPair, error) {
		_ = v.Cleanup(ctx) // best effort
		return nil, err
	}

	// 2. Move peer side into PeerNetns if requested.
	if v.PeerNetns != "" {
		if err := runIP(ctx, "", "link", "set", "dev", v.PeerIfName, "netns", v.PeerNetns); err != nil {
			return cleanupOnErr(fmt.Errorf("move %s to netns %s: %w", v.PeerIfName, v.PeerNetns, err))
		}
	}

	// 3. Configure IP + bring up host side (root ns).
	if v.HostIPCIDR != "" {
		if err := linkAddrAddAndUp(ctx, "", v.HostIfName, v.HostIPCIDR); err != nil {
			return cleanupOnErr(fmt.Errorf("configure host iface %s: %w", v.HostIfName, err))
		}
	} else {
		if err := linkSetUp(ctx, "", v.HostIfName); err != nil {
			return cleanupOnErr(fmt.Errorf("bring up host iface %s: %w", v.HostIfName, err))
		}
	}

	// 4. Configure IP + bring up peer side (PeerNetns or root).
	if v.PeerIPCIDR != "" {
		if err := linkAddrAddAndUp(ctx, v.PeerNetns, v.PeerIfName, v.PeerIPCIDR); err != nil {
			return cleanupOnErr(fmt.Errorf("configure peer iface %s: %w", v.PeerIfName, err))
		}
	} else {
		if err := linkSetUp(ctx, v.PeerNetns, v.PeerIfName); err != nil {
			return cleanupOnErr(fmt.Errorf("bring up peer iface %s: %w", v.PeerIfName, err))
		}
	}

	// 5. Optional: add default route in peer netns via host side address.
	// This assumes:
	//   - Peer is in a separate netns (v.PeerNetns != "")
	//   - Host side has an IP (v.HostIPCIDR != "")
	if v.PeerNetns != "" && v.HostIPCIDR != "" {
		gwIP, err := ipFromCIDR(v.HostIPCIDR)
		if err != nil {
			return cleanupOnErr(fmt.Errorf("parse host IP CIDR %q: %w", v.HostIPCIDR, err))
		}

		// ip netns exec <peer> ip route replace default via <gwIP> dev <peerIfName>
		if err := runIP(ctx, v.PeerNetns,
			"route", "replace", "default",
			"via", gwIP,
			"dev", v.PeerIfName,
		); err != nil {
			return cleanupOnErr(fmt.Errorf("add default route in netns %s: %w", v.PeerNetns, err))
		}
	}

	// 6. Add iptables rule to allow netns to netns forwarding via host ns.
	if err := v.addForwardRules(ctx); err != nil {
        return cleanupOnErr(fmt.Errorf("configure forwarding rules for %s: %w", v.PeerIPCIDR, err))
    }

	return v, nil
}

// Cleanup deletes the veth pair and (optionally) the peer netns it created.
// Idempotent-ish: repeated calls are fine.
func (v *VethPair) Cleanup(ctx context.Context) error {
	var firstErr error

	// Remove iptables rules first (so we don't leave dead references).
    if err := v.deleteForwardRules(ctx); err != nil {
        firstErr = fmt.Errorf("delete forwarding rules: %w", err)
    }

	if v.created {
		// Deleting one side of a veth pair from root removes both ends,
		// even if the peer is in another netns.
		if err := runIP(ctx, "", "link", "del", "dev", v.HostIfName); err != nil && !isNotFoundErr(err) {
			firstErr = fmt.Errorf("delete veth pair %s: %w", v.HostIfName, err)
		} else {
			v.created = false
		}
	}

	if v.deletePeerNetnsOnDone {
		if err := v.cleanupNetnsOnly(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// cleanupNetnsOnly removes the peer netns if it was created by this VethPair.
func (v *VethPair) cleanupNetnsOnly(ctx context.Context) error {
	if v.peerNetnsCreated && v.PeerNetns != "" {
		if err := deleteNetns(ctx, v.PeerNetns); err != nil &&
			!strings.Contains(err.Error(), "No such file") &&
			!strings.Contains(err.Error(), "does not exist") {
			return fmt.Errorf("delete peer netns %s: %w", v.PeerNetns, err)
		}
		v.peerNetnsCreated = false
	}
	return nil
}

// --- helpers ---

const ifNameMaxLen = 15

func genIfName(prefix string) string {
	if len(prefix) >= ifNameMaxLen {
		return prefix[:ifNameMaxLen]
	}

	suffixLen := ifNameMaxLen - len(prefix)
	// We'll generate more hex than needed and trim.
	// Each byte -> 2 hex chars.
	byteLen := (suffixLen + 1) / 2

	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		// fallback if /dev/urandom fails
		return prefix[:min(len(prefix), ifNameMaxLen)]
	}

	hexStr := hex.EncodeToString(b)
	return prefix + hexStr[:suffixLen]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func normalizeNetns(ns string) string {
	if ns == "" {
		return ""
	}
	if ns == "host" {
		return ""
	}
	return ns
}

// ensureNetns ensures that an ip-netns exists (returns whether it was created).
func ensureNetns(ctx context.Context, name string) (bool, error) {
	path := filepath.Join("/var/run/netns", name)
	if err := exec.CommandContext(ctx, "test", "-e", path).Run(); err == nil {
		return false, nil // already exists
	}

	if err := runIP(ctx, "", "netns", "add", name); err != nil {
		if strings.Contains(err.Error(), "File exists") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func deleteNetns(ctx context.Context, name string) error {
	err := runIP(ctx, "", "netns", "del", name)
	if err != nil &&
		!strings.Contains(err.Error(), "No such file") &&
		!strings.Contains(err.Error(), "does not exist") {
		return err
	}
	return nil
}

// runIP runs `ip` optionally in a given ip-netns (nsName == "" means root).
func runIP(ctx context.Context, nsName string, args ...string) error {
	fullArgs := make([]string, 0, len(args)+4)
	if nsName != "" {
		fullArgs = append(fullArgs, "netns", "exec", nsName, "ip")
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "ip", fullArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("ip %v: %v (%s)", fullArgs, err, msg)
		}
		return fmt.Errorf("ip %v: %w", fullArgs, err)
	}
	return nil
}

func runIPTables(ctx context.Context, args ...string) error {
    cmd := exec.CommandContext(ctx, "iptables", args...)
    var stderr bytes.Buffer
    cmd.Stderr = &stderr

    if err := cmd.Run(); err != nil {
        msg := strings.TrimSpace(stderr.String())
        if msg != "" {
            return fmt.Errorf("iptables %v: %v (%s)", args, err, msg)
        }
        return fmt.Errorf("iptables %v: %w", args, err)
    }
    return nil
}

func linkAddrAddAndUp(ctx context.Context, nsName, ifName, cidr string) error {
	if err := runIP(ctx, nsName, "addr", "add", cidr, "dev", ifName); err != nil {
		return err
	}
	return linkSetUp(ctx, nsName, ifName)
}

func linkSetUp(ctx context.Context, nsName, ifName string) error {
	return runIP(ctx, nsName, "link", "set", "dev", ifName, "up")
}

// isNotFoundErr checks if ip reported "Cannot find device" or similar.
func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "Cannot find device") ||
		strings.Contains(s, "does not exist")
}

func ipFromCIDR(cidr string) (string, error) {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

const labInternalCIDR = "10.0.0.0/8"

func (v *VethPair) addForwardRules(ctx context.Context) error {
    // We key the firewall rule off the peer side CIDR (netns side).
    if v.PeerIPCIDR == "" {
        return nil
    }

    // 10/8 -> peer
    if err := runIPTables(ctx,
        "-I", "DOCKER-USER", "1",
        "-s", labInternalCIDR,
        "-d", v.PeerIPCIDR,
        "-j", "ACCEPT",
    ); err != nil {
        return err
    }

    // peer -> 10/8
    if err := runIPTables(ctx,
        "-I", "DOCKER-USER", "1",
        "-s", v.PeerIPCIDR,
        "-d", labInternalCIDR,
        "-j", "ACCEPT",
    ); err != nil {
        // best-effort rollback of the first rule
        _ = v.deleteForwardRules(ctx)
        return err
    }

    v.forwardRulesAdded = true
    return nil
}

func (v *VethPair) deleteForwardRules(ctx context.Context) error {
    if !v.forwardRulesAdded || v.PeerIPCIDR == "" {
        return nil
    }

    var firstErr error

    // Delete must match exactly the rules we inserted.
    if err := runIPTables(ctx,
        "-D", "DOCKER-USER",
        "-s", labInternalCIDR,
        "-d", v.PeerIPCIDR,
        "-j", "ACCEPT",
    ); err != nil && !isIptablesRuleNotFound(err) {
        firstErr = err
    }

    if err := runIPTables(ctx,
        "-D", "DOCKER-USER",
        "-s", v.PeerIPCIDR,
        "-d", labInternalCIDR,
        "-j", "ACCEPT",
    ); err != nil && !isIptablesRuleNotFound(err) && firstErr == nil {
        firstErr = err
    }

    if firstErr == nil {
        v.forwardRulesAdded = false
    }
    return firstErr
}

func isIptablesRuleNotFound(err error) bool {
    if err == nil {
        return false
    }
    s := err.Error()
    // iptables errors when deleting a non-existent rule vary a bit;
    // we treat these as "already cleaned up".
    return strings.Contains(s, "No chain/target/match by that name") ||
        strings.Contains(s, "Bad rule") ||
        strings.Contains(s, "iptables: No such file or directory")
}
