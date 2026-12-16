import fc from "fast-check";

// A property budget is its run count, never wall-clock time: a loaded host slows a run
// instead of failing it, and vitest fails a property that runs past its test timeout.
fc.configureGlobal({
  numRuns: 1000,
  verbose: fc.VerbosityLevel.VeryVerbose,
  endOnFailure: false,
});
