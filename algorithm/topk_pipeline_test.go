package algorithm_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/algorithm"
	"github.com/Laisky/go-utils/v7/common"
)

// topKStream makes one finite public input stream without a background producer.
func topKStream(values []int) <-chan int {
	ch := make(chan int, len(values))
	for _, value := range values {
		ch <- value
	}
	close(ch)
	return ch
}

// TestTopKPublicPipeline checks both public orderings against the entire sorted input.
func TestTopKPublicPipeline(t *testing.T) {
	for _, size := range []int{0, 1, 63, 1024} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(123, 456))
			values := make([]int, size)
			for i := range values {
				values[i] = rng.IntN(41) - 20
			}
			sorted := append(make([]int, 0, size), values...)
			slices.Sort(sorted)
			for _, k := range []int{1, 8, 64, size + 1} {
				n := min(k, size)
				small, err := algorithm.GetSmallestNItems(topKStream(values), k)
				require.NoError(t, err)
				require.Equal(t, sorted[:n], small)
				large, err := algorithm.GetLargestNItems(topKStream(values), k)
				require.NoError(t, err)
				reversed := append(make([]int, 0, n), sorted[size-n:]...)
				slices.Reverse(reversed)
				require.Equal(t, reversed, large)
			}
		})
	}
	_, err := algorithm.GetTopKItems(topKStream(nil), 0, common.SortOrderAsc)
	require.Error(t, err)
	_, err = algorithm.GetTopKItems(topKStream(nil), 1, common.SortOrder(17))
	require.Error(t, err)
}

// BenchmarkTopKPublicPipeline times a full finite channel through public top-K selection.
func BenchmarkTopKPublicPipeline(b *testing.B) {
	const size = 8192
	for _, tc := range []struct {
		name string
		k    int
	}{
		{"random/k=32", 32}, {"random/k=4096", 4096}, {"ascending/k=32", 32},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rng := rand.New(rand.NewPCG(123, 456))
			input := make([]int, size)
			for i := range input {
				if tc.name == "ascending/k=32" {
					input[i] = i
				} else {
					input[i] = rng.IntN(size)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				got, err := algorithm.GetLargestNItems(topKStream(input), tc.k)
				if err != nil || len(got) != tc.k {
					b.Fatalf("returned %d values: %v", len(got), err)
				}
			}
		})
	}
}
