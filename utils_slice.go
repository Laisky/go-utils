package utils

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/algorithm"
	"github.com/Laisky/go-utils/v7/common"
)

// UniqueStrings remove duplicate string in slice
func UniqueStrings(vs []string) []string {
	seen := make(map[string]struct{})
	j := 0
	for _, v := range vs {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			vs[j] = v
			j++
		}
	}

	clear(vs[j:])
	return vs[:j:j]
}

// RemoveEmpty remove duplicate string in slice
func RemoveEmpty(vs []string) (r []string) {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			r = append(r, v)
		}
	}

	return
}

// TrimEleSpaceAndRemoveEmpty remove duplicate string in slice
func TrimEleSpaceAndRemoveEmpty(vs []string) (r []string) {
	for _, v := range vs {
		v = strings.TrimSpace(v)
		if v != "" {
			r = append(r, v)
		}
	}

	return
}

// Contains if collection contains ele
func Contains[V comparable](collection []V, ele V) bool {
	return slices.Contains(collection, ele)
}

// ConvertMap2StringKey convert any map to `map[string]any`
func ConvertMap2StringKey(inputMap any) map[string]any {
	v := reflect.ValueOf(inputMap)
	if v.Kind() != reflect.Map {
		return nil
	}

	m2 := make(map[string]any, v.Len())
	entries := v.MapRange()
	for entries.Next() {
		k := entries.Key()
		if k.Kind() == reflect.Interface {
			m2[k.Elem().String()] = entries.Value().Interface()
		} else {
			m2[fmt.Sprint(k)] = entries.Value().Interface()
		}
	}

	return m2
}

// ReverseSlice reverse slice
func ReverseSlice[T any](s []T) {
	slices.Reverse(s)
}

// RemoveEmptyVal remove empty value in map
func RemoveEmptyVal(m map[string]any) map[string]any {
	for k, v := range m {
		value := reflect.ValueOf(v)
		if !value.IsValid() || value.IsZero() {
			delete(m, k)
			continue
		}

		switch value.Kind() {
		case reflect.Map:
			if nested, ok := v.(map[string]any); ok {
				RemoveEmptyVal(nested)
			}
			fallthrough
		case reflect.Slice, reflect.Array:
			if value.Len() == 0 {
				delete(m, k)
			}
		}
	}

	return m
}

// CombineSortedChain merges input channels sorted according to cmp.Less in the
// requested direction, retaining duplicate values.
func CombineSortedChain[T Sortable](sortOrder common.SortOrder, chans ...chan T) (result chan T, err error) {
	if len(chans) == 0 {
		return nil, errors.New("chans cannot be empty")
	} else if len(chans) == 1 {
		return chans[0], nil
	}

	inputs := slices.Clone(chans)
	result = make(chan T)
	go func() {
		defer close(result)
		heap := algorithm.NewPriorityQ[T](sortOrder)
		for _, ch := range inputs {
			if v, ok := <-ch; ok {
				heap.Push(&algorithm.PriorityItem[T]{Val: v, Name: ch})
			}
		}

		for heap.Len() > 0 {
			item := heap.Pop().(*algorithm.PriorityItem[T]) //nolint:forcetypeassert // this queue only holds stream heads
			result <- item.Val
			ch := item.Name.(chan T) //nolint:forcetypeassert // each head holds its input channel
			if v, ok := <-ch; ok {
				item.Val = v
				heap.Push(item)
			}
		}
	}()

	return result, nil
}

// FilterSlice filters a slice inplace
func FilterSlice[T any](s []T, f func(v T) bool) []T {
	var j int
	for _, v := range s {
		if f(v) {
			s[j] = v
			j++
		}
	}

	clear(s[j:])
	return s[:j:j]
}
