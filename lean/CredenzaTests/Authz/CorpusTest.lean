/- Every corpus case gives its required result, and corpus ids are unique. -/
import CredenzaTests.Authz.Check

open Oracle Oracle.Scenarios

#guard corpus.all fun sc => sc.case.run == sc.want
#guard (corpus.map (·.id)).eraseDups.length == corpus.length
#guard scenarios.length == 46
#guard corpus.length == 46 + 2 * 18 + 12 + 2 * 3
