package utils_test

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	utils "github.com/Laisky/go-utils/v7"
	"github.com/Laisky/go-utils/v7/common"
)

// closedStream returns a sorted fixture channel with all values already queued.
func closedStream[T common.Sortable](values ...T) chan T {
	ch := make(chan T, len(values))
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
	allEmpty, err := utils.CombineSortedChain(common.SortOrderAsc, closedStream[int](), closedStream[int]())
	require.NoError(t, err)
	_, ok := <-allEmpty
	require.False(t, ok)
}

// TestSortedFloatStreamEndToEnd checks merging NaNs, infinities, zero and ordinary floats.
func TestSortedFloatStreamEndToEnd(t *testing.T) {
	t.Run("float32", func(t *testing.T) { checkSortedFloatStream[float32](t) })
	t.Run("float64", func(t *testing.T) { checkSortedFloatStream[float64](t) })
}

// checkSortedFloatStream compares the public merge with sorting all values in memory.
func checkSortedFloatStream[T float32 | float64](t *testing.T) {
	t.Helper()
	nan, negZero := T(math.NaN()), T(math.Copysign(0, -1))
	for _, order := range []common.SortOrder{common.SortOrderAsc, common.SortOrderDesc} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			inputs := [][]T{{}, {nan, T(math.Inf(-1)), 0, 1}, {nan, -3, negZero, T(math.Inf(1))}, {nan, 2}}
			var want []T
			streams := make([]chan T, 0, len(inputs))
			for _, input := range inputs {
				want = append(want, input...)
				if order == common.SortOrderDesc {
					slices.Reverse(input)
				}
				streams = append(streams, closedStream(input...))
			}
			slices.Sort(want)
			if order == common.SortOrderDesc {
				slices.Reverse(want)
			}
			merged, err := utils.CombineSortedChain(order, streams...)
			require.NoError(t, err)
			var got []T
			for value := range merged {
				got = append(got, value)
			}
			require.True(t, slices.EqualFunc(got, want, func(a, b T) bool { return cmp.Compare(a, b) == 0 }),
				"got %v; want %v", got, want)
		})
	}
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
