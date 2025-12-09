package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/hanapedia/sandbox/pkg/netns"
	"github.com/hanapedia/sandbox/veth-pair/generated"
)

func main() {
	ctx := context.Background()

	vpt1, err := NewVethPairWithTCXCounter(ctx, "10.0.0.1/24", "10.0.0.2/24", "ns1")
	if err != nil {
		log.Fatal("Failed to create veth pair with tcx program:", err)
	}
	defer vpt1.Close(ctx)

	vpt2, err := NewVethPairWithTCXCounter(ctx, "10.0.1.1/24", "10.0.1.2/24", "ns2")
	if err != nil {
		log.Fatal("Failed to create veth pair with tcx program:", err)
	}
	defer vpt2.Close(ctx)

	// Periodically fetch the packet counter from PktCount,
	// exit the program when interrupted.
	tick := time.Tick(time.Second)
	stop := make(chan os.Signal, 5)
	signal.Notify(stop, os.Interrupt)
	for {
		select {
		case <-tick:
			vpt1.LookUpConter()
			vpt2.LookUpConter()
		case <-stop:
			log.Print("Received signal, exiting..")
			return
		}
	}
}

type VethPairWithTCXCounter struct {
	vp   *netns.VethPair
	objs generated.CounterObjects
	link link.Link
}

func NewVethPairWithTCXCounter(ctx context.Context, hcidr, pcidr, pnetns string) (*VethPairWithTCXCounter, error) {
	vp, err := netns.NewVethPair(ctx, netns.Options{
		HostIPCIDR: hcidr,
		PeerIPCIDR: pcidr,

		PeerNetns:                pnetns,
		EnsurePeerNetns:          true,
		DeletePeerNetnsOnCleanup: true,
	})
	if err != nil {
		return nil, err
	}

	// host side: root netns, vp.HostIfName
	// peer side: ns1, vp.PeerIfName
	log.Printf("created veth %s (host) <-> %s (ns %s)", vp.HostIfName, vp.PeerIfName, vp.PeerNetns)

	// Load the compiled eBPF ELF and load it into the kernel.
	var objs generated.CounterObjects
	if err := generated.LoadCounterObjects(&objs, nil); err != nil {
		return nil, err
	}

	iface, err := net.InterfaceByName(vp.HostIfName)
	if err != nil {
		return nil, err
	}

	// Attach count_packets to the network interface.
	link, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   objs.CountPackets,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		return nil, err
	}

	log.Printf("Counting incoming packets on %s..", vp.HostIfName)

	return &VethPairWithTCXCounter{
		vp:   vp,
		objs: objs,
		link: link,
	}, nil
}

func (vpt *VethPairWithTCXCounter) Close(ctx context.Context) {
	vpt.objs.Close()
	vpt.link.Close()
	vpt.vp.Cleanup(ctx)
}

func (vpt *VethPairWithTCXCounter) LookUpConter() error {
	var count uint64
	if err := vpt.objs.PktCount.Lookup(uint32(0), &count); err != nil {
		return err
	}
	log.Printf("Received %d packets on %s", count, vpt.vp.HostIfName)
	return nil
}
