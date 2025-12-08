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

	vp, err := netns.NewVethPair(ctx, netns.Options{
		HostIPCIDR: "10.0.0.1/24",
		PeerIPCIDR: "10.0.0.2/24",

		PeerNetns:                "ns1",
		EnsurePeerNetns:          true,
		DeletePeerNetnsOnCleanup: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer vp.Cleanup(ctx)

	// host side: root netns, vp.HostIfName
	// peer side: ns1, vp.PeerIfName
	log.Printf("created veth %s (host) <-> %s (ns %s)", vp.HostIfName, vp.PeerIfName, vp.PeerNetns)

	// Load the compiled eBPF ELF and load it into the kernel.
	var objs generated.CounterObjects
	if err := generated.LoadCounterObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects:", err)
	}
	defer objs.Close()

	iface, err := net.InterfaceByName(vp.HostIfName)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", vp.HostIfName, err)
	}

	// Attach count_packets to the network interface.
	link, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   objs.CountPackets,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		log.Fatal("Attaching TCX Ingress:", err)
	}
	defer link.Close()

	log.Printf("Counting incoming packets on %s..", vp.HostIfName)

	// Periodically fetch the packet counter from PktCount,
	// exit the program when interrupted.
	tick := time.Tick(time.Second)
	stop := make(chan os.Signal, 5)
	signal.Notify(stop, os.Interrupt)
	for {
		select {
		case <-tick:
			var count uint64
			err := objs.PktCount.Lookup(uint32(0), &count)
			if err != nil {
				log.Fatal("Map lookup:", err)
			}
			log.Printf("Received %d packets", count)
		case <-stop:
			log.Print("Received signal, exiting..")
			return
		}
	}
}
