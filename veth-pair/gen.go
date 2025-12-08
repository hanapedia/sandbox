package main

//go:generate go tool bpf2go -output-dir generated/ -go-package generated -tags linux Counter ../bpf/tc_counter.bpf.c
