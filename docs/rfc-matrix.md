# RFC Compliance Matrix — `ospf-rust`

| RFC / Section | Feature | Status |
| :--- | :--- | :--- |
| RFC 2328 §A.3 | OSPFv2 packet header, Hello, DBD, LSR, LSU, LSAck codecs | Planned (Phase 1) |
| RFC 2328 §A.4 | Router-LSA (1), Network-LSA (2), Summary-LSA (3), AS-External-LSA (5) | Planned (Phase 1) |
| RFC 1008 | Fletcher-16 LSA checksum | Planned (Phase 1) |
| RFC 2328 §9, §10 | Interface FSM (P2P + Broadcast DR/BDR) & Neighbor FSM (Down..Full) | Planned (Phase 2) |
| RFC 2328 §12, §13 | LSDB aging, MaxAge flush, reliable flooding, LSAck | Planned (Phase 2) |
| RFC 2328 §16 | Dijkstra SPF with ECMP & sorted-vector RIB diff | Planned (Phase 2) |
| RFC 8405 | IETF SPF delay backoff algorithm | Planned (Phase 2) |
| RFC 5340 | OSPFv3 IPv6 packet & LSA codecs (0x2001/0x2002/0x0008/0x2009/0x4005) | Planned (Phase 1/3) |
| RFC 5340 §4 | OSPFv3 LSDB, SPF, and IPv6 FIB installation | Planned (Phase 3) |
