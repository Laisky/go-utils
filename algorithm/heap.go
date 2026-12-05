package algorithm

import (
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

// GetTopKItems calculate topN by heap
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
		// Unordered float values keep the existing heap-comparator behavior.
		if v != v || boundary.Val != boundary.Val {
			q.Push(&PriorityItem[T]{Val: v})
			q.Pop()
			continue
		}
		if (sortOrder == common.SortOrderAsc && v < boundary.Val) ||
			(sortOrder == common.SortOrderDesc && v > boundary.Val) {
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
