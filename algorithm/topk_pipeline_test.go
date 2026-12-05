package algorithm_test

import (
	"cmp"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/algorithm"
	"github.com/Laisky/go-utils/v7/common"
)

// topKStream makes one finite public input stream without a background producer.
func topKStream[T common.Sortable](values []T) <-chan T {
	ch := make(chan T, len(values))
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
	_, err := algorithm.GetTopKItems(topKStream[int](nil), 0, common.SortOrderAsc)
	require.Error(t, err)
	_, err = algorithm.GetTopKItems(topKStream[int](nil), 1, common.SortOrder(17))
	require.Error(t, err)
}

// TestTopKFloats checks selection, eviction order and priority-queue consistency.
func TestTopKFloats(t *testing.T) {
	t.Run("float32", func(t *testing.T) { checkTopKFloats[float32](t) })
	t.Run("float64", func(t *testing.T) { checkTopKFloats[float64](t) })
}

// checkTopKFloats checks each cut in both directions against Go's sorted float oracle.
func checkTopKFloats[T float32 | float64](t *testing.T) {
	t.Helper()
	nan, negZero := T(math.NaN()), T(math.Copysign(0, -1))
	for _, input := range [][]T{
		{nan}, {nan, nan}, {nan, 2, 1}, {2, nan, 1}, {1, 2, nan},
		{2, nan, T(math.Inf(-1)), 0, negZero, T(math.Inf(1)), nan, 2, -3},
	} {
		for _, order := range []common.SortOrder{common.SortOrderAsc, common.SortOrderDesc} {
			want := slices.Clone(input)
			slices.Sort(want)
			if order == common.SortOrderDesc {
				slices.Reverse(want)
			}

			t.Run(fmt.Sprintf("%v/order=%d", input, order), func(t *testing.T) {
				assertOrder := func(got, expected []T) {
					t.Helper()
					require.True(t, slices.EqualFunc(got, expected, func(a, b T) bool { return cmp.Compare(a, b) == 0 }),
						"got %v; want %v", got, expected)
				}
				q := algorithm.NewPriorityQ[T](order)
				for _, value := range input {
					q.Push(algorithm.PriorityItem[T]{Val: value})
				}
				ordered := make([]T, 0, len(input))
				for q.Len() > 0 {
					ordered = append(ordered, q.Pop().GetVal())
				}
				assertOrder(ordered, want)

				for k := 1; k <= len(input)+1; k++ {
					t.Run(fmt.Sprintf("k=%d", k), func(t *testing.T) {
						expected := want[:min(k, len(want))]
						var got []T
						var err error
						if order == common.SortOrderAsc {
							got, err = algorithm.GetSmallestNItems(topKStream(input), k)
						} else {
							got, err = algorithm.GetLargestNItems(topKStream(input), k)
						}
						require.NoError(t, err)
						assertOrder(got, expected)
						raw, err := algorithm.GetTopKItems(topKStream(input), k, order)
						require.NoError(t, err)
						slices.Reverse(raw)
						assertOrder(raw, expected)
					})
				}
			})
		}
	}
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
