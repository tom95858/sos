#!/bin/sh
# Run the queries in ast_query_test.in through ast_parse() against a
# scratch container and compare the results with ast_query_test.exp
srcdir=${srcdir:-.}
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
# The index and key plugins are loaded by name from the build tree
LD_LIBRARY_PATH=../ods/src/.libs:../sos/src/.libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
export LD_LIBRARY_PATH
./ast_query_test "$dir/cont" build < /dev/null || exit 1
./ast_query_test "$dir/cont" < "$srcdir/ast_query_test.in" > ast_query_test.out 2>&1 || exit 1
diff -u "$srcdir/ast_query_test.exp" ast_query_test.out
