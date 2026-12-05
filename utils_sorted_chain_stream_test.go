package utils_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	utils "github.com/Laisky/go-utils/v7"
	"github.com/Laisky/go-utils/v7/common"
)

// closedStream returns a sorted fixture channel with all values already queued.
func closedStream(values ...int) chan int {
	ch := make(chan int, len(values))
	for _, v := range values {
		ch <- v
	}
	close(ch)
	return ch
}

// TestSortedStreamEndToEnd verifies full consumption through the public merge API.
func TestSortedStreamEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order common.SortOrder
	}{
		{"ascending", common.SortOrderAsc},
		{"descending", common.SortOrderDesc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs := [][]int{{}, {1, 2, 2, 4, 8, 13}, {2, 2, 7}, {3, 6, 7, 9}, {}}
			want := []int{1, 2, 2, 2, 2, 3, 4, 6, 7, 7, 8, 9, 13}
			if tc.order == common.SortOrderDesc {
				for _, input := range inputs {
					slices.Reverse(input)
				}
				slices.Reverse(want)
			}
			streams := make([]chan int, 0, len(inputs))
			for _, input := range inputs {
				streams = append(streams, closedStream(input...))
			}
			merged, err := utils.CombineSortedChain(tc.order, streams...)
			require.NoError(t, err)
			var got []int
			for value := range merged {
				got = append(got, value)
			}
			require.Equal(t, want, got)
		})
	}
	stream := closedStream(5)
	one, err := utils.CombineSortedChain(common.SortOrderAsc, stream)
	require.NoError(t, err)
	require.Equal(t, stream, one)
	require.Equal(t, 5, <-one)
	allEmpty, err := utils.CombineSortedChain(common.SortOrderAsc, closedStream(), closedStream())
	require.NoError(t, err)
	_, ok := <-allEmpty
	require.False(t, ok)
}

// BenchmarkSortedStreamEndToEnd measures creation and complete draining of finite public streams.
func BenchmarkSortedStreamEndToEnd(b *testing.B) {
	for _, count := range []int{3, 32} {
		b.Run(fmt.Sprintf("streams=%d", count), func(b *testing.B) {
			const valuesPerStream = 256
			b.ReportAllocs()
			for b.Loop() {
				inputs := make([]chan int, count)
				for stream := range inputs {
					ch := make(chan int, valuesPerStream)
					for row := range valuesPerStream {
						ch <- row*count + stream
					}
					close(ch)
					inputs[stream] = ch
				}
				merged, err := utils.CombineSortedChain(common.SortOrderAsc, inputs...)
				if err != nil {
					b.Fatal(err)
				}
				n := 0
				for v := range merged {
					if v != n {
						b.Fatalf("value %d, want %d", v, n)
					}
					n++
				}
				if n != count*valuesPerStream {
					b.Fatalf("received %d values", n)
				}
			}
		})
	}
}
