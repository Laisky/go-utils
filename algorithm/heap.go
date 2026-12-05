package algorithm

import (
	"cmp"
	"container/heap"
	"slices"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/common"
)

// GetLargestNItems get N highest priority items
func GetLargestNItems[T common.Sortable](inputChan <-chan T, topN int) ([]T, error) {
	return getTopKInOrder(inputChan, topN, common.SortOrderDesc)
}

// GetSmallestNItems get N smallest priority items
func GetSmallestNItems[T common.Sortable](inputChan <-chan T, topN int) ([]T, error) {
	return getTopKInOrder(inputChan, topN, common.SortOrderAsc)
}

// getTopKInOrder reverses heap eviction order into the public sorted order.
func getTopKInOrder[T common.Sortable](inputChan <-chan T, topN int, order common.SortOrder) ([]T, error) {
	result, err := GetTopKItems(inputChan, topN, order)
	if err != nil {
		return nil, errors.Wrap(err, "get topK items")
	}

	slices.Reverse(result)
	return result, nil
}

// GetTopKItems selects the top N values in the requested order and returns them
// in heap eviction order (the reverse of the requested order). Ordering follows
// cmp.Less: NaNs sort before other values in ascending order, and NaNs and signed
// zeros compare equal within their respective groups.
func GetTopKItems[T common.Sortable](
	inputChan <-chan T,
	topN int,
	sortOrder common.SortOrder,
) (result []T, err error) {
	if topN < 1 {
		return nil, errors.Errorf("topN must greater than 0")
	}

	var heapSort common.SortOrder
	switch sortOrder {
	case common.SortOrderAsc:
		heapSort = common.SortOrderDesc
	case common.SortOrderDesc:
		heapSort = common.SortOrderAsc
	default:
		return nil, errors.Errorf("unsupported sort order %v", sortOrder)
	}

	q := NewPriorityQ[T](heapSort)
	for v := range inputChan {
		if q.Len() < topN {
			q.Push(&PriorityItem[T]{Val: v})
			continue
		}
		boundary := q.Peek().(*PriorityItem[T]) //nolint:forcetypeassert // this queue only holds pointers
		if (sortOrder == common.SortOrderAsc && cmp.Less(v, boundary.Val)) ||
			(sortOrder == common.SortOrderDesc && cmp.Less(boundary.Val, v)) {
			boundary.Val = v
			heap.Fix(q.q, 0)
		}
	}

	result = make([]T, 0, q.Len())
	for q.Len() != 0 {
		it := q.Pop()
		result = append(result, it.GetVal())
	}

	return result, nil
}
