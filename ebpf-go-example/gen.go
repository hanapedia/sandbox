package main

//go:generate go tool bpf2go -output-dir generated/ -go-package generated -tags linux Counter ../bpf/xdp_counter.bpf.c
