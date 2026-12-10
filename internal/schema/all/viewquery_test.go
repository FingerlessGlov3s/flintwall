package all

import "testing"

// Every view in the filter table and the paging table is a view the registry has, so a path that is renamed
// cannot leave a declaration that applies to nothing; and the views that declare filters serve them.
func TestViewDeclarationsHaveViews(t *testing.T) {
	views := map[string]bool{}
	withQuery := map[string]int{}
	for _, o := range Objects() {
		if o.View || o.Path == "/ip/route" || o.Path == "/ipv6/route" { // the route table is read as a kernel view
			views[o.Path] = true
			withQuery[o.Path] = len(o.Query)
		}
	}
	for p := range viewQueries {
		if !views[p] {
			t.Errorf("filters are declared for %s, which is not a view", p)
		} else if withQuery[p] == 0 {
			t.Errorf("%s declares filters in the table and serves none", p)
		}
	}
	for p := range viewPaging {
		if !views[p] {
			t.Errorf("paging is declared for %s, which is not a view", p)
		}
	}
	if withQuery["/firewall/connection"] < 20 {
		t.Errorf("the connection view serves %d filters", withQuery["/firewall/connection"])
	}
	for _, o := range Objects() {
		for _, f := range o.Query {
			if f.Name == "limit" || f.Name == "after" || f.Name == "sort" || f.Name == "fields" {
				t.Errorf("%s declares %s as a filter: it is a paging parameter", o.Path, f.Name)
			}
			if f.Help == "" {
				t.Errorf("%s: filter %s has no help", o.Path, f.Name)
			}
		}
	}
}
