// Package timefmt renders times for the CLI, alerts, and runbooks.
package timefmt

import (
	"fmt"
	"time"
)

func mon(t time.Time) string { return t.Month().String()[:3] }
func wd(t time.Time) string  { return t.Weekday().String()[:3] }
func hm(t time.Time) string  { return fmt.Sprintf("%02d:%02d", t.Hour(), t.Minute()) }

// Clock is hours, minutes and seconds.
func Clock(t time.Time) string { return t.Format(time.TimeOnly) }

// Minute is the full date with hours and minutes.
func Minute(t time.Time) string { return t.Format(time.DateOnly) + " " + hm(t) }

// Short is month, day, hours and minutes.
func Short(t time.Time) string { return fmt.Sprintf("%s %d %s", mon(t), t.Day(), hm(t)) }

// ShortSec is month, day and clock.
func ShortSec(t time.Time) string { return fmt.Sprintf("%s %d %s", mon(t), t.Day(), Clock(t)) }

// Day is month, day and year.
func Day(t time.Time) string { return fmt.Sprintf("%s %d %d", mon(t), t.Day(), t.Year()) }

// WeekdayClock is the weekday with hours and minutes.
func WeekdayClock(t time.Time) string { return wd(t) + " " + hm(t) }

// WeekdayShort is the weekday, month, day, hours and minutes.
func WeekdayShort(t time.Time) string { return wd(t) + " " + Short(t) }

// MonthDayClock is the numeric month and day with the clock.
func MonthDayClock(t time.Time) string {
	return fmt.Sprintf("%02d-%02d %s", int(t.Month()), t.Day(), Clock(t))
}
