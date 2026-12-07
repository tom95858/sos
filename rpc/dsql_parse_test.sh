#!/bin/sh
# Run the DSOS/QL parser over the test queries and compare the ASTs
# and error messages with the expected output.
srcdir=${srcdir:-.}
out=dsql_parse_test.out
./dsql_parse_test < "$srcdir/dsql_parse_test.in" > "$out"
if diff -u "$srcdir/dsql_parse_test.exp" "$out"; then
	rm -f "$out"
	exit 0
fi
exit 1
