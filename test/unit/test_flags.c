#include <r_flag.h>
#include "minunit.h"

bool test_r_flag_get_set(void) {
	RFlag *flags;
	RFlagItem *fi;

	flags = r_flag_new ();
	mu_assert_notnull (flags, "r_flag_new () failed");

	r_flag_set (flags, "foo", 1024, 50);
	fi = r_flag_get_in (flags, 1024);
	mu_assert_notnull (fi, "cannot find 'foo' flag at 1024");

	r_flag_set (flags, "foo", 300LL, 0);
	fi = r_flag_get_in (flags, 0);
	mu_assert_null (fi, "found a flag at 0 while there is none");
	fi = r_flag_get_in (flags, 300LL);
	mu_assert_notnull (fi, "cannot find 'foo' flag at 300LL");

	fi = r_flag_get (flags, "foo");
	mu_assert_notnull (fi, "cannot find 'foo' flag");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_by_spaces(void) {
	RFlag *flags;
	RFlagItem *fi;

	flags = r_flag_new ();
	r_flag_space_set (flags, "sp1");
	r_flag_set (flags, "foo1", 1024, 50);
	r_flag_set (flags, "foo2", 1024, 0);
	r_flag_space_set (flags, "sp2");
	r_flag_set (flags, "foo3", 1024, 50);
	r_flag_set (flags, "foo4", 1024, 0);
	r_flag_space_set (flags, "sp3");
	r_flag_set (flags, "foo5", 1024, 50);
	r_flag_set (flags, "foo6", 1024, 0);
	r_flag_space_set (flags, "sp4");
	r_flag_set (flags, "foo7", 1024, 50);

	fi = r_flag_get_by_spaces (flags, false, 1024, "sp2", "sp4", NULL);
	mu_assert_notnull (fi, "should be retrieved");
	mu_assert_streq (fi->name, "foo3", "first defined in sp2 should be get");

	fi = r_flag_get_by_spaces (flags, false, 1024, NULL);
	mu_assert_notnull (fi, "something should be retrieved");
	mu_assert_streq (fi->name, "foo1", "a random one should be get (the first)");

	fi = r_flag_get_by_spaces (flags, false, 1024, "sp5", "sp8", "sp1", "sp3", "sp10", NULL);
	mu_assert_notnull (fi, "something should be retrieved");
	mu_assert_streq (fi->name, "foo1", "first defined in sp1 should be get");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_get_at(void) {
	RFlag *flag = r_flag_new ();

	r_flag_space_set (flag, "sp1");
	RFlagItem *foo = r_flag_set (flag, "foo", 1024, 0);

	RFlagItem *fi;
	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_ptreq (fi, foo, "flag at exact");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "no flag at -1");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "no flag at +1");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_ptreq (fi, foo, "flag at exact");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "no flag at -1");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_ptreq (fi, foo, "flag at +1");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_ptreq (fi, foo, "flag at +more");

	r_flag_space_set (flag, "sp2");

	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "space mask");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_null (fi, "space mask");

	RFlagItem *oof = r_flag_set (flag, "oof", 1234, 0);

	fi = r_flag_get_at (flag, 1234, false);
	mu_assert_ptreq (fi, oof, "other space");

	r_flag_space_set (flag, "sp1");

	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "non-interference of spaces");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 2048, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");

	r_flag_free (flag);
	mu_end;
}

bool test_r_flag_get_at_priority_and_boundaries(void) {
	RFlag *flag = r_flag_new ();

	r_flag_space_set (flag, "main");
	RFlagItem *first = r_flag_set (flag, "section.first", 0x100, 1);
	r_flag_set (flag, "fcn.middle", 0x100, 1);
	RFlagItem *best = r_flag_set (flag, "sym.best", 0x100, 1);

	RFlagItem *fi = r_flag_get_at (flag, 0x100, true);
	mu_assert_ptreq (fi, best, "exact lookup uses flag priority");
	fi = r_flag_get_at (flag, 0x101, true);
	mu_assert_ptreq (fi, first, "closest lookup uses insertion order");

	r_flag_set (flag, "register_only", 0x180, 1);
	fi = r_flag_get_at (flag, 0x181, true);
	mu_assert_ptreq (fi, first, "closest lookup skips register-only nodes");

	r_flag_space_set (flag, "other");
	r_flag_set (flag, "other.flag", 0x200, 1);
	r_flag_space_set (flag, "main");
	fi = r_flag_get_at (flag, 0x201, true);
	mu_assert_ptreq (fi, first, "closest lookup skips other spaces");

	RFlagItem *zero = r_flag_set (flag, "zero", 0, 1);
	RFlagItem *middle = r_flag_set (flag, "middle", 0x34, 1);
	RFlagItem *highest = r_flag_set (flag, "highest", UT64_MAX, 1);
	fi = r_flag_get_at (flag, 0, true);
	mu_assert_ptreq (fi, zero, "address zero is cached correctly");
	fi = r_flag_get_at (flag, UT64_MAX - 1, true);
	mu_assert_ptreq (fi, first, "lookup below UT64_MAX uses the preceding node");
	fi = r_flag_get_at (flag, UT64_MAX, true);
	mu_assert_ptreq (fi, highest, "UT64_MAX exact lookup works");

	flag->mask = 0xff;
	fi = r_flag_get_at (flag, 0x1234, false);
	mu_assert_ptreq (fi, middle, "mask applies before exact lookup");
	fi = r_flag_get_at (flag, 0x1235, true);
	mu_assert_ptreq (fi, middle, "mask applies before cached closest lookup");
	flag->mask = 0;

	r_flag_space_set (flag, "above");
	r_flag_set (flag, "above.first", 10, 1);
	fi = r_flag_get_at (flag, 9, true);
	mu_assert_null (fi, "lookup below the first cached node returns null");

	r_flag_free (flag);
	mu_end;
}

bool test_r_flag_get_at_cache_invalidation(void) {
	RFlag *flag = r_flag_new ();

	r_flag_space_set (flag, "main");
	RFlagItem *base = r_flag_set (flag, "base", 0x100, 1);
	RFlagItem *fi = r_flag_get_at (flag, 0x500, true);
	mu_assert_ptreq (fi, base, "initial cache lookup");

	RFlagItem *fresh = r_flag_set (flag, "fresh", 0x400, 1);
	fi = r_flag_get_at (flag, 0x401, true);
	mu_assert_ptreq (fi, fresh, "set invalidates cache");

	mu_assert_true (r_flag_rename (flag, fresh, "register_fresh"), "rename to register name");
	fi = r_flag_get_at (flag, 0x401, true);
	mu_assert_ptreq (fi, base, "rename to register name invalidates cache");
	mu_assert_true (r_flag_rename (flag, fresh, "fresh_again"), "rename from register name");
	fi = r_flag_get_at (flag, 0x401, true);
	mu_assert_ptreq (fi, fresh, "rename from register name invalidates cache");

	mu_assert_true (r_flag_move (flag, 0x400, 0x450), "move cached flag");
	fi = r_flag_get_at (flag, 0x430, true);
	mu_assert_ptreq (fi, base, "move removes the old cached address");
	fi = r_flag_get_at (flag, 0x451, true);
	mu_assert_ptreq (fi, fresh, "move adds the new cached address");

	mu_assert_eq (r_flag_relocate (flag, 0x450, 0, 0x480), 1, "relocate cached flag");
	fi = r_flag_get_at (flag, 0x470, true);
	mu_assert_ptreq (fi, base, "relocate removes the old cached address");
	fi = r_flag_get_at (flag, 0x481, true);
	mu_assert_ptreq (fi, fresh, "relocate adds the new cached address");

	mu_assert_true (r_flag_unset (flag, fresh), "unset cached flag");
	fi = r_flag_get_at (flag, 0x500, true);
	mu_assert_ptreq (fi, base, "unset invalidates cache");

	r_flag_space_set (flag, "other");
	RFlagItem *other = r_flag_set (flag, "other.flag", 0x600, 1);
	fi = r_flag_get_at (flag, 0x601, true);
	mu_assert_ptreq (fi, other, "space switch rebuilds cache");
	mu_assert_true (r_flag_space_unset (flag, "other"), "delete cached space");
	fi = r_flag_get_at (flag, 0x601, true);
	mu_assert_ptreq (fi, other, "deleted-space flags become global");
	r_flag_space_set (flag, "other");
	fi = r_flag_get_at (flag, 0x601, true);
	mu_assert_null (fi, "recreated space cannot reuse deleted-space cache");
	RFlagItem *moved_space = r_flag_set (flag, "space.move", 0x680, 1);
	RSpace *other_space = r_flag_space_cur (flag);
	r_flag_space_set (flag, "main");
	fi = r_flag_get_at (flag, 0x681, true);
	mu_assert_ptreq (fi, base, "cache excludes flags from another space");
	RSpace *main_space = r_flag_space_cur (flag);
	mu_assert_true (r_flag_item_set_space (flag, moved_space, main_space), "move item into cached space");
	fi = r_flag_get_at (flag, 0x681, true);
	mu_assert_ptreq (fi, moved_space, "space reassignment adds a cached node");
	mu_assert_true (r_flag_item_set_space (flag, moved_space, other_space), "move item out of cached space");
	fi = r_flag_get_at (flag, 0x681, true);
	mu_assert_ptreq (fi, base, "space reassignment removes a cached node");

	r_flag_unset_all (flag);
	r_flag_space_set (flag, "new");
	RFlagItem *after_reset = r_flag_set (flag, "after.reset", 0x700, 1);
	fi = r_flag_get_at (flag, 0x701, true);
	mu_assert_ptreq (fi, after_reset, "unset all invalidates cache");

	r_flag_free (flag);
	mu_end;
}

bool test_r_flag_rename_unset_all(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_notnull (flags, "r_flag_new () failed");

	RFlagItem *fi = r_flag_set (flags, "foo", 1024, 4);
	mu_assert_notnull (fi, "cannot set foo flag");
	r_flag_item_set_realname (flags, fi, "real.foo");
	mu_assert_streq (fi->realname, "real.foo", "realname set");
	mu_assert_true (r_flag_rename (flags, fi, "bar"), "rename foo to bar");
	mu_assert_null (r_flag_get (flags, "foo"), "old flag name must be gone");
	mu_assert_ptreq (r_flag_get (flags, "bar"), fi, "new flag name must resolve");
	mu_assert_streq (fi->realname, "bar", "rename resets realname");

	r_flag_unset_all (flags);
	mu_assert_eq (r_flag_count (flags, NULL), 0, "unset all clears flags");
	fi = r_flag_set (flags, "baz", 2048, 8);
	mu_assert_notnull (fi, "cannot set flag after unset all");
	mu_assert_ptreq (r_flag_get (flags, "baz"), fi, "flag set after unset all resolves");

	r_flag_free (flags);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_r_flag_get_set);
	mu_run_test (test_r_flag_by_spaces);
	mu_run_test (test_r_flag_get_at);
	mu_run_test (test_r_flag_get_at_priority_and_boundaries);
	mu_run_test (test_r_flag_get_at_cache_invalidation);
	mu_run_test (test_r_flag_rename_unset_all);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
