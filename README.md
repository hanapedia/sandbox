# eBPF Playground

A toy project to play around with eBPF.

## 1. netns -> root netns -> netns with redirect peer.
`veth-pairs-redirect-peer/` contains a toy eBPF program that enables networking between two netns each connected to host via veth pair.
