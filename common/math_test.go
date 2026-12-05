package common

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNumber2RomanFrozenV7 verifies every supported value against the original Unicode encoding.
func TestNumber2RomanFrozenV7(t *testing.T) {
	const original = "d1eb724618a23179f88012d9c9b570aede9e4d06b4f30912e0f9f46f3e49d72a"
	digest := sha256.New()
	for n := 1; n <= 3999; n++ {
		_, err := io.WriteString(digest, Number2Roman(n)+"\n")
		require.NoError(t, err)
	}
	require.Equal(t, original, fmt.Sprintf("%x", digest.Sum(nil)))
}

// TestAbsInt64 verifies that AbsInt64 returns the magnitude of zero, plus or minus one, and values
// near the int64 limits, saturating math.MinInt64 to math.MaxInt64 instead of overflowing the way
// a float64 round trip through math.Abs does.
func TestAbsInt64(t *testing.T) {
	// int64: -9223372036854775808 ~ 9223372036854775807
	// Abs(math.MinInt64) == math.MinInt64
	v := int(math.Abs(float64(math.MinInt64)))
	require.Equal(t, v, math.MinInt64)

	type args struct {
		v int64
	}
	tests := []struct {
		name string
		args args
		want int64
	}{
		{"0", args{int64(math.MaxInt64)}, int64(math.MaxInt64)},
		{"1", args{int64(math.MinInt64)}, int64(math.MaxInt64)},
		{"1", args{int64(math.MinInt64 + 1)}, int64(math.MaxInt64)},
		{"1", args{int64(math.MinInt64 + 2)}, int64(math.MaxInt64 - 1)},
		{"2", args{int64(0)}, int64(0)},
		{"3", args{int64(-1)}, int64(1)},
		{"4", args{int64(1)}, int64(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AbsInt64(tt.args.v); got != tt.want {
				t.Errorf("AbsInt64() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAbsInt32 verifies that AbsInt32 returns the magnitude of zero, plus or minus one, and values
// near the int32 limits, saturating math.MinInt32 to math.MaxInt32.
func TestAbsInt32(t *testing.T) {
	type args struct {
		v int32
	}
	tests := []struct {
		name string
		args args
		want int32
	}{
		{"0", args{int32(math.MaxInt32)}, int32(math.MaxInt32)},
		{"1", args{int32(math.MinInt32)}, int32(math.MaxInt32)},
		{"1", args{int32(math.MinInt32 + 1)}, int32(math.MaxInt32)},
		{"1", args{int32(math.MinInt32 + 2)}, int32(math.MaxInt32 - 1)},
		{"2", args{int32(0)}, int32(0)},
		{"3", args{int32(-1)}, int32(1)},
		{"4", args{int32(1)}, int32(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AbsInt32(tt.args.v); got != tt.want {
				t.Errorf("AbsInt32() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestRound logs how float32, float64, and untyped-constant arithmetic represent 1.005 * 100 and
// 1.005 * 1.005 next to the result of Round(1.005, 2), documenting floating-point precision
// pitfalls; it makes no assertions.
func TestRound(t *testing.T) {
	{
		r32 := float32(1.005) * 100                  // 100.5
		r64 := float64(1.005) * 100                  // 100.499
		r64v2 := 1.005 * 100                         // 100.5
		r64v3 := 1.005 * float64(100)                // 100.499
		r64v4 := float64(1.005) * 100.0              // 100.499
		r64v5 := math.Round(float64(1.005) * 100.0)  // 100
		r64v6 := fmt.Sprintf("%.2f", float64(1.005)) // "1.00"
		r2 := Round(1.005, 2)
		t.Log(r32, r64, r64v2, r64v3, r64v4, r64v5, r64v6)
		t.Log(r2)
	}

	{
		const m float64 = 100.0
		r := 1.005 * m
		t.Log(r) // 100.499
	}

	{
		var n = 1.005
		const m = 1.005
		const m2 = float64(1.005)
		rn := n * n    // 1.01002499
		rm := m * m    // 1.010025
		rm2 := m2 * m2 // 1.01002499
		t.Log(rn, rm, rm2)
	}
}

// FuzzHumanReadableByteCount seeds the corpus with representative byte counts and verifies that
// HumanReadableByteCount, for any byte count with si either true or false, returns a non-empty
// string that ends with the byte unit suffix B.
func FuzzHumanReadableByteCount(f *testing.F) {
	type args struct {
		bytes int64
		si    bool
	}
	for _, test := range []struct {
		name    string
		args    args
		wantRet string
	}{
		{"0", args{1, true}, "1B"},
		{"1", args{12, true}, "12B"},
		{"2", args{0, true}, "0B"},
		{"3", args{1024, true}, "1KB"},
		{"4", args{1025, true}, "1KB"},
		{"5", args{1004, false}, "1KB"},
		{"6", args{1005, false}, "1.01KB"},
		{"7", args{1006, false}, "1.01KB"},
		{"8", args{1000000, false}, "1MB"},
		{"9", args{1005000, false}, "1.01MB"},
	} {
		f.Add(test.args.bytes, test.args.si)
	}

	f.Fuzz(func(t *testing.T, bytes int64, si bool) {
		recv := HumanReadableByteCount(bytes, si)
		require.Contains(t, []string{"B", "KB", "MB", "GB", "TB", "PB", "EB"}, string(recv[len(recv)-1]))
		require.Greater(t, len(recv), 0)
	})

}

// func TestHumanReadableByteCount(t *testing.T) {
// 	type args struct {
// 		bytes int64
// 		si    bool
// 	}
// 	tests := []struct {
// 		name    string
// 		args    args
// 		wantRet string
// 	}{
// 		{"0", args{1, true}, "1B"},
// 		{"1", args{12, true}, "12B"},
// 		{"2", args{0, true}, "0B"},
// 		{"3", args{1024, true}, "1KB"},
// 		{"4", args{1025, true}, "1KB"},
// 		{"5", args{1004, false}, "1KB"},
// 		{"6", args{1005, false}, "1.01KB"},
// 		{"7", args{1006, false}, "1.01KB"},
// 		{"8", args{1000000, false}, "1MB"},
// 		{"9", args{1005000, false}, "1.01MB"},
// 	}
// 	for _, tt := range tests {
// 		t.Run(tt.name, func(t *testing.T) {
// 			if gotRet := HumanReadableByteCount(tt.args.bytes, tt.args.si); gotRet != tt.wantRet {
// 				t.Errorf("HumanReadableByteCount() = %v, want %v", gotRet, tt.wantRet)
// 			}
// 		})
// 	}
// }

// FuzzMinInt verifies that Min on two arbitrary ints is independent of argument order and never
// exceeds either argument.
func FuzzMinInt(f *testing.F) {
	f.Add(1, 2)
	f.Add(-1, 2)
	f.Add(33, -2)

	f.Fuzz(func(t *testing.T, arg1, arg2 int) {
		rev1 := Min(arg1, arg2)
		rev2 := Min(arg2, arg1)
		require.Equal(t, rev1, rev2)
		require.LessOrEqual(t, rev1, arg1)
		require.LessOrEqual(t, rev1, arg2)
	})
}

// FuzzMinStr verifies that Min on two arbitrary strings is independent of argument order and is
// lexicographically no greater than either argument.
func FuzzMinStr(f *testing.F) {
	f.Add("a", "b")
	f.Add("4324a", "br4r")
	f.Add("~", "&!#@*()")

	f.Fuzz(func(t *testing.T, arg1, arg2 string) {
		rev1 := Min(arg1, arg2)
		rev2 := Min(arg2, arg1)
		require.Equal(t, rev1, rev2)
		require.LessOrEqual(t, rev1, arg1)
		require.LessOrEqual(t, rev1, arg2)
	})
}

// TestMin verifies that Min returns the smallest of several ints, floats, or strings regardless
// of position, and panics when called without arguments.
func TestMin(t *testing.T) {
	require.Equal(t, Min(-1, 2, 3), -1)
	require.Equal(t, Min(1, -2, 3), -2)
	require.Equal(t, Min(4, 2, 3), 2)
	require.Equal(t, Min(4.2, 2.0, 3.1), 2.0)
	require.Equal(t, Min("a", "b", "c"), "a")
	require.Panics(t, func() { Min[int]() })
}

// TestMax verifies that Max returns the largest of several ints, floats, or strings regardless
// of position, and panics when called without arguments.
func TestMax(t *testing.T) {
	require.Equal(t, Max(-1, 2, 3), 3)
	require.Equal(t, Max(1, -2, 3), 3)
	require.Equal(t, Max(4, 2, 3), 4)
	require.Equal(t, Max(4.2, 2.0, 3.1), 4.2)
	require.Equal(t, Max("a", "b", "c"), "c")
	require.Panics(t, func() { Max[int]() })
}

// func TestIntersectSortedChans(t *testing.T) {
// 	nChan := 5

// 	var wg sync.WaitGroup
// 	chans := make([]chan int, nChan)
// 	sets := make([]gset.Set[int], nChan)
// 	arrs := make([][]int, nChan)
// 	for i := 0; i < nChan; i++ {
// 		wg.Add(1)
// 		chans[i] = make(chan int)
// 		sets[i] = gset.NewSet[int]()
// 		go func(i int) {
// 			defer wg.Done()

// 			last := 0
// 			randor := rand.New(rand.NewSource(time.Now().UnixNano()))
// 			for j := 0; j < 1000; j++ {
// 				last += randor.Intn(2)
// 				sets[i].Add(last)
// 				arrs[i] = append(arrs[i], last)
// 				chans[i] <- last
// 			}

// 			close(chans[i])
// 		}(i)
// 	}

// 	got := gset.NewSet[int]()
// 	resultChan, err := IntersectSortedChans(chans...)
// 	require.NoError(t, err)
// 	for v := range resultChan {
// 		got.Add(v)
// 	}

// 	wg.Wait()

// 	expect := sets[0]
// 	t.Log("arr<0>:", arrs[0])
// 	for i := 1; i < nChan; i++ {
// 		t.Logf("arr<%d>:%v", i, arrs[i])
// 		expect = expect.Intersect(sets[i])
// 	}

// 	t.Log("expect:", expect.ToSlice())
// 	t.Log("got:", got.ToSlice())
// 	require.NotEqual(t, len(got.ToSlice()), 0)
// 	require.True(t, got.Equal(expect))
// 	// t.Error()
// }

// TestFallTr verifies Go fallthrough semantics: a matching switch case that ends in fallthrough
// also runs the next case body, so the later assignment wins.
func TestFallTr(t *testing.T) {
	a := "a"
	var got string
	switch a {
	case "a":
		got = "a"
		fallthrough
	case "b":
		got = "b"
	}

	require.Equal(t, "b", got)
}

// TestNumber2Roman_Comprehensive verifies that Number2Roman converts single digits, tens,
// hundreds, thousands, and composite values up to 3999 into Unicode Roman numeral characters,
// and returns an empty string for negative numbers, zero, and values above 3999.
func TestNumber2Roman_Comprehensive(t *testing.T) {
	tests := []struct {
		name string
		n    int
		want string
	}{
		// Edge cases
		{"negative", -1, ""},
		{"zero", 0, ""},
		{"above max", 4000, ""},
		{"max valid", 3999, "ⅯⅯⅯⅭⅯⅩⅭⅨ"},

		// Single digit numbers
		{"1 to 9", 1, "Ⅰ"},
		{"2", 2, "Ⅱ"},
		{"3", 3, "Ⅲ"},
		{"4", 4, "Ⅳ"},
		{"5", 5, "Ⅴ"},
		{"6", 6, "Ⅵ"},
		{"7", 7, "Ⅶ"},
		{"8", 8, "Ⅷ"},
		{"9", 9, "Ⅸ"},

		// Tens
		{"10", 10, "Ⅹ"},
		{"40", 40, "ⅩⅬ"},
		{"50", 50, "Ⅼ"},
		{"90", 90, "ⅩⅭ"},

		// Hundreds
		{"100", 100, "Ⅽ"},
		{"400", 400, "ⅭⅮ"},
		{"500", 500, "Ⅾ"},
		{"900", 900, "ⅭⅯ"},

		// Thousands
		{"1000", 1000, "Ⅿ"},
		{"2000", 2000, "ⅯⅯ"},
		{"3000", 3000, "ⅯⅯⅯ"},

		// Complex numbers
		{"1994", 1994, "ⅯⅭⅯⅩⅭⅣ"},
		{"2023", 2023, "ⅯⅯⅩⅩⅢ"},
		{"3549", 3549, "ⅯⅯⅯⅮⅩⅬⅨ"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Number2Roman(tt.n)
			require.Equal(t, tt.want, got)
		})
	}
}

// FuzzNumber2Roman verifies that Number2Roman returns an empty string for any int outside 1 to
// 3999, and otherwise a non-empty string made only of Unicode Roman numeral code points
// U+2160 through U+216F.
func FuzzNumber2Roman(f *testing.F) {
	// Add initial corpus
	f.Add(1)
	f.Add(49)
	f.Add(99)
	f.Add(499)
	f.Add(999)
	f.Add(3999)

	f.Fuzz(func(t *testing.T, n int) {
		result := Number2Roman(n)

		// Verify properties that should always be true
		if n < 1 || n > 3999 {
			require.Empty(t, result)
		} else {
			require.NotEmpty(t, result)
			// Verify result only contains valid Roman numeral characters
			validChars := "\u2160\u2161\u2162\u2163\u2164\u2165\u2166\u2167\u2168\u2169\u216A\u216B\u216C\u216D\u216E\u216F"
			for _, ch := range result {
				require.Contains(t, validChars, string(ch))
			}
		}
	})
}

// TestMin_EdgeCases verifies Min for a single value, identical values, all-negative values, and
// inputs that contain math.MaxInt or math.MinInt.
func TestMin_EdgeCases(t *testing.T) {
	tests := []struct {
		name string
		args []int
		want int
	}{
		{
			name: "single value",
			args: []int{42},
			want: 42,
		},
		{
			name: "all same values",
			args: []int{5, 5, 5},
			want: 5,
		},
		{
			name: "negative numbers",
			args: []int{-10, -5, -15},
			want: -15,
		},
		{
			name: "max int",
			args: []int{math.MaxInt, 0, 1},
			want: 0,
		},
		{
			name: "min int",
			args: []int{math.MinInt, 0, -1},
			want: math.MinInt,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Min(tt.args...)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestMax_EdgeCases verifies Max for a single value, identical values, all-negative values, and
// inputs that contain math.MaxInt or math.MinInt.
func TestMax_EdgeCases(t *testing.T) {
	tests := []struct {
		name string
		args []int
		want int
	}{
		{
			name: "single value",
			args: []int{42},
			want: 42,
		},
		{
			name: "all same values",
			args: []int{5, 5, 5},
			want: 5,
		},
		{
			name: "negative numbers",
			args: []int{-10, -5, -15},
			want: -5,
		},
		{
			name: "max int",
			args: []int{math.MaxInt, 0, 1},
			want: math.MaxInt,
		},
		{
			name: "min int",
			args: []int{math.MinInt, 0, -1},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Max(tt.args...)
			require.Equal(t, tt.want, got)
		})
	}
}
