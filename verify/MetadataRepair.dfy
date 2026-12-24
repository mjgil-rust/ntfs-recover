module MetadataRepair {
  function CountBits(bits: bv8, length: nat): nat
    decreases length
  {
    if length == 0 then 0 else ((bits & 1) as nat) + CountBits(bits >> 1, length - 1)
  }

  method Allocate(existing: bv8, claimed: bv8) returns (updated: bv8, count: nat)
    ensures updated & existing == existing
    ensures updated & !claimed == existing & !claimed
    ensures updated & !existing == claimed & !existing
    ensures updated & claimed == claimed
    ensures updated | claimed == updated
    ensures count == CountBits(updated & !existing, 8)
  {
    updated := existing | claimed;
    count := CountBits(claimed & !existing, 8);
  }

  datatype Span = Span(lo: nat, hi: nat)
  datatype Layout = Rejected | Accepted(spans: seq<Span>)

  ghost predicate Ordered(separators: seq<nat>) {
    forall i: nat | i + 1 < |separators| :: separators[i] < separators[i+1]
  }

  ghost predicate Valid(keyCount: nat, separators: seq<nat>) {
    (|separators| == 0 || separators[|separators|-1] < keyCount) && Ordered(separators)
  }

  function Lower(separators: seq<nat>, i: nat): nat
    requires i <= |separators|
  {
    if i == 0 then 0 else separators[i-1] + 1
  }

  function Upper(keyCount: nat, separators: seq<nat>, i: nat): nat
    requires i <= |separators|
  {
    if i == |separators| then keyCount else separators[i]
  }

  lemma OrderedBounds(separators: seq<nat>, i: nat, j: nat)
    requires Ordered(separators) && i <= j < |separators|
    ensures separators[i] <= separators[j]
    decreases j - i
  {
    if i < j {
      OrderedBounds(separators, i, j-1);
    }
  }

  method Partition(keyCount: nat, separators: seq<nat>) returns (result: Layout)
    ensures result.Accepted? <==> Valid(keyCount, separators)
    ensures result.Accepted? ==> |result.spans| == |separators| + 1
    ensures result.Accepted? ==>
              (forall i: nat | i < |result.spans| :: result.spans[i] ==
                                                     Span(Lower(separators, i), Upper(keyCount, separators, i)))
    ensures result.Accepted? ==>
              (forall i: nat | i < |result.spans| :: result.spans[i].lo <= result.spans[i].hi <= keyCount)
    ensures result.Accepted? ==>
              (forall i: nat, j: nat | i < j < |result.spans| :: result.spans[i].hi < result.spans[j].lo)
    ensures result.Accepted? ==>
              (forall i: nat, j: nat | i < |result.spans| && j < |separators| ::
                 !(result.spans[i].lo <= separators[j] < result.spans[i].hi))
    ensures result.Accepted? ==>
              (forall k: nat | k < keyCount && k !in separators ::
                 exists i: nat | i < |result.spans| :: result.spans[i].lo <= k < result.spans[i].hi)
  {
    if |separators| > 0 && separators[|separators|-1] >= keyCount {
      return Rejected;
    }
    var i: nat := 0;
    while i + 1 < |separators|
      invariant i == 0 || i < |separators|
      invariant forall j: nat | j < i :: separators[j] < separators[j+1]
      decreases |separators| - i
    {
      if separators[i] >= separators[i+1] {
        return Rejected;
      }
      i := i + 1;
    }
    assert Valid(keyCount, separators);
    var spans := seq(|separators| + 1, j requires 0 <= j <= |separators| =>
      Span(Lower(separators, j), Upper(keyCount, separators, j)));
    forall j: nat | j < |spans|
      ensures spans[j].lo <= spans[j].hi <= keyCount
    {
      if j < |separators| {
        OrderedBounds(separators, j, |separators|-1);
      }
    }
    forall a: nat, b: nat | a < b < |spans|
      ensures spans[a].hi < spans[b].lo
    {
      OrderedBounds(separators, a, b-1);
    }
    forall a: nat, b: nat | a < |spans| && b < |separators|
      ensures !(spans[a].lo <= separators[b] < spans[a].hi)
    {
      if b < a {
        OrderedBounds(separators, b, a-1);
      } else {
        OrderedBounds(separators, a, b);
      }
    }
    forall k: nat | k < keyCount && k !in separators
      ensures exists j: nat | j < |spans| :: spans[j].lo <= k < spans[j].hi
    {
      ghost var j: nat := 0;
      while j < |separators| && separators[j] < k
        invariant j <= |separators|
        invariant Lower(separators, j) <= k
        decreases |separators| - j
      {
        j := j + 1;
      }
      if j < |separators| {
        assert separators[j] in separators;
      }
      assert spans[j].lo <= k < spans[j].hi;
    }
    return Accepted(spans);
  }

  datatype Journal = Empty | Clean | Pending | Indeterminate
  datatype Action = Skip | Replay | Unverified | Unsupported

  function Decide(state: Journal, flags: bv16): (action: Action)
    ensures action == Replay <==> state.Pending? && flags <= 1
    ensures action == Skip <==> (state.Empty? || state.Clean?) && flags <= 1
    ensures action == Unverified <==> state.Indeterminate?
    ensures action == Unsupported <==> !state.Indeterminate? && flags > 1
  {
    if state.Indeterminate? then Unverified
    else if flags > 1 then Unsupported
    else match state
         case Pending => Replay
         case Empty => Skip
         case Clean => Skip
         case Indeterminate => Unverified
  }

  function ActionCode(action: Action): nat {
    match action
    case Skip => 0
    case Replay => 1
    case Unverified => 2
    case Unsupported => 3
  }

  method EmitPartition(n: nat, separators: seq<nat>) {
    var result := Partition(n, separators);
    print "REPAIR-LEAVES ", n, " ", |separators|;
    for i := 0 to |separators| {
      print " ", separators[i];
    }
    match result
    case Rejected => print " rejected\n";
    case Accepted(spans) =>
      print " accepted";
      for i := 0 to |spans| {
        print " ", spans[i].lo, " ", spans[i].hi;
      }
      print "\n";
  }

  method Main() {
    for existing := 0 to 256 {
      for claimed := 0 to 256 {
        var updated, count := Allocate(existing as bv8, claimed as bv8);
        print "REPAIR-BITMAP ", existing, " ", claimed, " ", updated as nat, " ", count, "\n";
      }
    }

    for n := 0 to 5 {
      EmitPartition(n, []);
      for a := 0 to 6 {
        EmitPartition(n, [a]);
        for b := 0 to 6 {
          EmitPartition(n, [a, b]);
          for c := 0 to 6 {
            EmitPartition(n, [a, b, c]);
          }
        }
      }
    }

    var journals := [Empty, Clean, Pending, Indeterminate];
    var options: seq<bv16> := [0, 1, 2, 32768, 65535];
    for i := 0 to |journals| {
      for j := 0 to |options| {
        print "REPAIR-JOURNAL ", i, " ", options[j] as nat, " ", ActionCode(Decide(journals[i], options[j])), "\n";
      }
    }
  }

  // Repair plans only set allocation bits that were zero. Provenance records
  // the original bitmap and the applied claim set so replay can be audited.
  datatype RepairPlan = RepairPlan(original: bv8, claimed: bv8)

  predicate PlanSafe(plan: RepairPlan) {
    plan.claimed & plan.original == 0
  }

  function ApplyPlan(plan: RepairPlan): bv8 {
    plan.original | plan.claimed
  }

  lemma PlanPreservesExisting(plan: RepairPlan)
    ensures ApplyPlan(plan) & plan.original == plan.original
    ensures ApplyPlan(plan) & !plan.claimed == plan.original & !plan.claimed
    ensures ApplyPlan(plan) & !plan.original == plan.claimed & !plan.original
  {
  }

  lemma PlanIsIdempotent(plan: RepairPlan)
    ensures ApplyPlan(plan) | plan.claimed == ApplyPlan(plan)
  {
  }

  lemma SafePlanChangesOnlyClaimedBits(plan: RepairPlan)
    requires PlanSafe(plan)
    ensures (ApplyPlan(plan) & !plan.original) == plan.claimed
  {
  }

  datatype Provenance = Provenance(original: bv8, applied: bv8, source: nat)

  function RecordPlan(plan: RepairPlan, source: nat): Provenance {
    Provenance(plan.original, ApplyPlan(plan), source)
  }

  predicate ProvenanceMatches(plan: RepairPlan, proof: Provenance) {
    proof.original == plan.original && proof.applied == ApplyPlan(plan)
  }

  lemma ProvenanceRecordsExactChange(plan: RepairPlan, source: nat)
    ensures ProvenanceMatches(plan, RecordPlan(plan, source))
    ensures (RecordPlan(plan, source).applied & !plan.original) == (plan.claimed & !plan.original)
  {
  }
}
