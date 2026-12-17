module MftLayout {
  // Runlist deltas are signed. Keep the volume size within the domain
  // where both the offsets and positive run lengths fit on disk.
  const MaxSigned: nat := 9223372036854775807

  datatype Mapping = Mapping(vcn: nat, lcn: nat)
  datatype Run = Run(start: nat, count: nat)
  datatype Result = Rejected | Accepted(runs: seq<Run>)

  ghost predicate ItemFits(layout: seq<Mapping>, index: nat, boot: nat, clusters: nat)
    requires index < |layout|
  {
    layout[index].vcn == index &&
    0 < layout[index].lcn < clusters &&
    (index == 0 ==> layout[index].lcn == boot)
  }

  ghost predicate ValidPrefix(layout: seq<Mapping>, n: nat, boot: nat, clusters: nat)
    requires n <= |layout|
  {
    (forall i: nat | i < n :: ItemFits(layout, i, boot, clusters)) &&
    (forall i: nat, j: nat | i < j < n :: layout[i].lcn != layout[j].lcn)
  }

  ghost predicate ValidLayout(layout: seq<Mapping>, last: nat, boot: nat, clusters: nat) {
    last < clusters <= MaxSigned &&
    |layout| == last + 1 &&
    ValidPrefix(layout, |layout|, boot, clusters)
  }

  function Physical(layout: seq<Mapping>): seq<nat> {
    seq(|layout|, i requires 0 <= i < |layout| => layout[i].lcn)
  }

  function Clusters(run: Run): seq<nat> {
    seq(run.count, i => run.start + i)
  }

  ghost function Expand(runs: seq<Run>): seq<nat>
    decreases |runs|
  {
    if |runs| == 0 then []
    else Expand(runs[..|runs|-1]) + Clusters(runs[|runs|-1])
  }

  ghost predicate BoundedRuns(runs: seq<Run>, clusters: nat) {
    forall i: nat | i < |runs| ::
      runs[i].count > 0 && runs[i].start > 0 && runs[i].start + runs[i].count <= clusters
  }

  ghost predicate Coalesced(runs: seq<Run>) {
    forall i: nat | i + 1 < |runs| :: runs[i].start + runs[i].count != runs[i+1].start
  }

  lemma PhysicalAppend(layout: seq<Mapping>, i: nat)
    requires i < |layout|
    ensures Physical(layout[..i+1]) == Physical(layout[..i]) + [layout[i].lcn]
  {
    var extended := Physical(layout[..i+1]);
    var previous := Physical(layout[..i]) + [layout[i].lcn];
    forall j | 0 <= j < |extended|
      ensures extended[j] == previous[j]
    {
      if j < i {
        assert layout[..i+1][j] == layout[..i][j];
      } else {
        assert previous[j] == layout[i].lcn;
      }
    }
    assert extended == previous;
  }

  lemma ExpandAppend(prefix: seq<Run>, run: Run)
    ensures Expand(prefix + [run]) == Expand(prefix) + Clusters(run)
  {
    assert (prefix + [run])[..|prefix|] == prefix;
  }

  lemma ClustersExtend(run: Run)
    ensures Clusters(Run(run.start, run.count + 1)) ==
            Clusters(run) + [run.start + run.count]
  {
    var extended := Clusters(Run(run.start, run.count + 1));
    var previous := Clusters(run) + [run.start + run.count];
    forall i | 0 <= i < |extended|
      ensures extended[i] == previous[i]
    {
      if i == run.count {
        assert previous[i] == run.start + run.count;
      }
    }
    assert extended == previous;
  }

  method AddCluster(runs: seq<Run>, lcn: nat, clusters: nat) returns (out: seq<Run>)
    requires BoundedRuns(runs, clusters)
    requires Coalesced(runs)
    requires 0 < lcn < clusters
    ensures BoundedRuns(out, clusters)
    ensures Coalesced(out)
    ensures Expand(out) == Expand(runs) + [lcn]
  {
    var prefix := runs;
    var next := Run(lcn, 1);
    if |runs| > 0 {
      var previous := runs[|runs|-1];
      if previous.start + previous.count == lcn {
        prefix := runs[..|runs|-1];
        next := Run(previous.start, previous.count + 1);
        assert prefix + [previous] == runs;
        ExpandAppend(prefix, previous);
        ClustersExtend(previous);
      }
    }
    out := prefix + [next];
    ExpandAppend(prefix, next);
    forall i: nat | i < |out|
      ensures out[i].count > 0 && out[i].start > 0 && out[i].start + out[i].count <= clusters
    {
      if i < |prefix| {
        assert out[i] == runs[i];
      }
    }
    forall i: nat | i + 1 < |out|
      ensures out[i].start + out[i].count != out[i+1].start
    {
      if i + 1 < |prefix| {
        assert out[i] == runs[i] && out[i+1] == runs[i+1];
      } else if |prefix| < |runs| {
        assert out[i] == runs[i] && out[i+1].start == runs[i+1].start;
      } else {
        assert out[i] == runs[i] && out[i+1].start == lcn;
      }
    }
  }

  method EncodeLayout(layout: seq<Mapping>, last: nat, boot: nat, clusters: nat)
    returns (result: Result)
    ensures result.Accepted? <==> ValidLayout(layout, last, boot, clusters)
    ensures result.Accepted? ==> Expand(result.runs) == Physical(layout)
    ensures result.Accepted? ==> BoundedRuns(result.runs, clusters)
    ensures result.Accepted? ==> Coalesced(result.runs)
  {
    if last >= clusters || clusters > MaxSigned || |layout| != last + 1 {
      return Rejected;
    }

    var runs: seq<Run> := [];
    var seen: set<nat> := {};
    var i: nat := 0;
    while i < |layout|
      invariant i <= |layout|
      invariant ValidPrefix(layout, i, boot, clusters)
      invariant Expand(runs) == Physical(layout[..i])
      invariant BoundedRuns(runs, clusters)
      invariant Coalesced(runs)
      invariant seen == set j: nat | j < i :: layout[j].lcn
      decreases |layout| - i
    {
      var mapping := layout[i];
      if mapping.vcn != i || mapping.lcn == 0 || mapping.lcn >= clusters ||
         (i == 0 && mapping.lcn != boot) {
        assert !ItemFits(layout, i, boot, clusters);
        return Rejected;
      }
      if mapping.lcn in seen {
        ghost var earlier: nat :| earlier < i && layout[earlier].lcn == mapping.lcn;
        assert layout[earlier].lcn == layout[i].lcn;
        return Rejected;
      }

      assert ItemFits(layout, i, boot, clusters);
      assert ValidPrefix(layout, i+1, boot, clusters) by {
        forall a: nat, b: nat | a < b < i+1
          ensures layout[a].lcn != layout[b].lcn
        {
          if b == i {
            assert layout[a].lcn in seen;
          }
        }
      }
      runs := AddCluster(runs, mapping.lcn, clusters);
      PhysicalAppend(layout, i);
      seen := seen + {mapping.lcn};
      i := i + 1;
    }

    assert layout[..i] == layout;
    return Accepted(runs);
  }

  method Emit(layout: seq<Mapping>, last: nat, boot: nat, clusters: nat) {
    var result := EncodeLayout(layout, last, boot, clusters);
    print "MFT-LAYOUT ", last, " ", boot, " ", clusters, " ", |layout|;
    for i := 0 to |layout| {
      print " ", layout[i].vcn, " ", layout[i].lcn;
    }
    match result
    case Rejected =>
      print " rejected\n";
    case Accepted(runs) =>
      print " accepted ", |runs|;
      for i := 0 to |runs| {
        print " ", runs[i].start, " ", runs[i].count;
      }
      print "\n";
  }

  method Main() {
    // Enumerate two-entry inputs with gaps, duplicate VCNs, zero LCNs, aliases,
    // descending physical offsets, and a first cluster that disagrees with boot.
    for vcn0 := 0 to 3 {
      for vcn1 := 0 to 3 {
        for lcn0 := 0 to 5 {
          for lcn1 := 0 to 5 {
            Emit([Mapping(vcn0, lcn0), Mapping(vcn1, lcn1)], 1, 2, 4);
          }
        }
      }
    }
    for lcn0 := 0 to 5 {
      for lcn1 := 0 to 5 {
        for lcn2 := 0 to 5 {
          Emit([Mapping(0, lcn0), Mapping(1, lcn1), Mapping(2, lcn2)], 2, 1, 5);
        }
      }
    }
    Emit([], 0, 1, 8);
    Emit([], 18446744073709551615, 1, 8);
    Emit([Mapping(0, 1)], 0, 1, 1);
    Emit([Mapping(0, 6)], 0, 6, 8);
    Emit([Mapping(0, 6), Mapping(1, 5), Mapping(2, 6)], 2, 6, 8);
    Emit([Mapping(0, 6), Mapping(1, 4), Mapping(2, 5)], 2, 6, 8);
    Emit([Mapping(0, 1)], 0, 1, MaxSigned + 1);
    Emit([Mapping(0, MaxSigned - 1), Mapping(1, 1)], 1, MaxSigned - 1, MaxSigned);
    Emit([Mapping(0, 1), Mapping(1, 2)], 0, 1, 8);
    Emit([Mapping(0, 1)], 1, 1, 8);
    Emit(seq(128, i requires 0 <= i => Mapping(i, i + 1)), 127, 1, 129);
  }
}
