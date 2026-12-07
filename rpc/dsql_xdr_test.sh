#!/bin/sh
# Round-trip the DSOS/QL test queries through their XDR wire form and
# check that invalid wire queries are rejected.
srcdir=${srcdir:-.}
./dsql_xdr_test < "$srcdir/dsql_parse_test.in"
