package store

import (
	"reflect"
	"time"
)

// OnClock gives t, a time read back from a file, the monotonic reading of now, so that a later
// comparison with a time from the same process follows the clock that does not step. A saved time has
// only the wall clock; a chrony step made while the core runs would then end a deadline kept across a
// restart at once, or put it off by the step. The value is the same instant by the
// wall clock; only the clock a comparison uses changes. A zero t is left zero.
func OnClock(now, t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return now.Add(t.Round(0).Sub(now.Round(0)))
}

// AtWall returns a copy of v with every time.Time in it put as the wall clock reads now for the instant it
// names on the steady clock: now's wall reading plus the steady distance from now. A time the core kept on
// the steady clock (OnClock, or one read from the running clock) holds the wall reading it was made with; a
// step of the wall clock since then would otherwise be written into the record and applied to the time at
// the next restart (A-3276). A time with no steady reading is returned as it is. Only exported
// fields are followed, as the encoder does; a map's keys are left alone.
func AtWall[T any](now time.Time, v T) T {
	out := reflect.New(reflect.TypeOf(v)).Elem()
	out.Set(reflect.ValueOf(v))
	atWall(now, out)
	return out.Interface().(T)
}

var timeType = reflect.TypeOf(time.Time{})

func atWall(now time.Time, v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		c := reflect.New(v.Type().Elem())
		c.Elem().Set(v.Elem())
		atWall(now, c.Elem())
		v.Set(c)
	case reflect.Struct:
		if v.Type() == timeType {
			t := v.Interface().(time.Time)
			if !t.IsZero() {
				v.Set(reflect.ValueOf(now.Round(0).Add(t.Sub(now))))
			}
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				atWall(now, v.Field(i))
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		for i := 0; i < c.Len(); i++ {
			atWall(now, c.Index(i))
		}
		v.Set(c)
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			atWall(now, v.Index(i))
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		c := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(it.Value())
			atWall(now, e)
			c.SetMapIndex(it.Key(), e)
		}
		v.Set(c)
	case reflect.Interface:
		// Left as it is: the records hold none.
	}
}
