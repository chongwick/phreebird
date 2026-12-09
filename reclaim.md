Run `python3 dump_bug.py $ARGUMENTS` to load all context for bug $ARGUMENTS.
Analyze the UAF free/use sites, write `records/testcases/$ARGUMENTS_reclaim.php`, and verify it with `python3 reclaim_oracle.py $ARGUMENTS -n 1` before running the full check.
