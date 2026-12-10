// Package kroute reads the kernel's routes without parsing the ones a caller throws away (ROUTE-DUMPS-1): the dump is
// asked for one table and one protocol where the kernel can filter them, and a keep function sees each route's raw
// message before anything is parsed. A read that wants a few routes of a full table then costs the dump itself and
// not a parsed route per entry. Linux only.
package kroute
