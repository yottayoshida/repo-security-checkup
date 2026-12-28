// Why a checkup takes the lock of its clone before it asks the remote. In `none` and `after`, an older look at the remote can replace a newer one:
//   npx @informalsystems/quint run --main=before --invariant=neverBackwards --max-samples=20000 --max-steps=60 docs/model/overlapping.qnt
//
// Three checkups of one clone, in different worktrees or sessions.
// Not in here: what a checkup finds, and clones that are apart, because they share nothing.
// `before` says nothing about a folder that cannot be locked, a lock that does not reach the other checkup, and version 0.1.0, which takes none. Those are like `none`.
module overlapping {
  // Where a checkup takes the lock of the clone: never, after it asked the remote, or before.
  const LOCK: str

  type State = {
    clock: int,             // goes up with everything that happens
    step: str -> str,       // start, asked, loaded, done, refused, killed
    asked: str -> int,      // when this checkup looked at the remote
    holder: str,            // who has the lock, or ""
    saved: int,             // when the checkup looked at the remote whose result is saved, 0 for none
    backwards: bool,        // whether an older look ever replaced a newer one
  }

  var st: State

  pure val WHO = Set("a", "b", "c")

  action init = st' = {
    clock: 1, step: WHO.mapBy(_ => "start"), asked: WHO.mapBy(_ => 0), holder: "", saved: 0, backwards: false,
  }

  pure def free(s: State, who: str): bool = s.holder == "" or s.holder == who

  action ask(who) = all {
    st.step.get(who) == "start",
    if (LOCK == "before" and not(free(st, who)))
      st' = { ...st, step: st.step.set(who, "refused") }
    else
      st' = {
        ...st, clock: st.clock + 1, step: st.step.set(who, "asked"), asked: st.asked.set(who, st.clock),
        holder: if (LOCK == "before") who else st.holder,
      }
  }

  action load(who) = all {
    st.step.get(who) == "asked",
    if (LOCK == "after" and not(free(st, who)))
      st' = { ...st, step: st.step.set(who, "refused") }
    else
      st' = { ...st, clock: st.clock + 1, step: st.step.set(who, "loaded"), holder: if (LOCK == "after") who else st.holder }
  }

  // The file is replaced in one go, so a save has no halfway.
  action save(who) = all {
    st.step.get(who) == "loaded",
    st' = {
      ...st, clock: st.clock + 1, step: st.step.set(who, "done"), saved: st.asked.get(who),
      backwards: st.backwards or st.asked.get(who) < st.saved, holder: if (st.holder == who) "" else st.holder,
    }
  }

  // The system gives the lock back when a process ends in any way.
  action kill(who) = all {
    st.step.get(who).in(Set("asked", "loaded")),
    st' = { ...st, step: st.step.set(who, "killed"), holder: if (st.holder == who) "" else st.holder },
  }

  action again(who) = all {
    st.step.get(who).in(Set("done", "refused", "killed")),
    st.clock < 40,
    st' = { ...st, step: st.step.set(who, "start") },
  }

  action step = {
    nondet who = WHO.oneOf()
    any { ask(who), load(who), save(who), kill(who), again(who) }
  }

  val neverBackwards = not(st.backwards)

  // These have to break: they show that a run gets to the places that matter.
  val nobodyIsRefused = WHO.forall(who => st.step.get(who) != "refused")
  val nobodyIsKilled = WHO.forall(who => st.step.get(who) != "killed")
  val nothingNewerFollows = not(st.saved > 0 and WHO.exists(who => st.step.get(who) == "loaded" and st.asked.get(who) > st.saved))
}

module none { import overlapping(LOCK = "none").* }
module after { import overlapping(LOCK = "after").* }
module before { import overlapping(LOCK = "before").* }
