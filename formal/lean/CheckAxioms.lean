import Lean
import CapibaSpec

open Lean

def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

def isAuditedRoot (n : Name) : Bool :=
  let r := n.getRoot
  r == `CapibaSpec || r == `Stochology

#eval (do
  let env ← getEnv
  let mut thmCount : Nat := 0
  let mut defCount : Nat := 0
  for (name, cinfo) in env.constants.toList do
    if isAuditedRoot name then
      match cinfo with
      | .axiomInfo _ =>
        throwError "Forbidden axiom declaration in audited namespace: {name}"
      | .thmInfo _ =>
        thmCount := thmCount + 1
        let axioms ← collectAxioms name
        for ax in axioms do
          if !(allowedAxioms.contains ax) then
            throwError "Forbidden axiom {ax} used in theorem {name}"
      | .defnInfo _ =>
        defCount := defCount + 1
        let axioms ← collectAxioms name
        for ax in axioms do
          if !(allowedAxioms.contains ax) then
            throwError "Forbidden axiom {ax} used in def {name}"
      | _ => pure ()
  IO.println s!"Audited {thmCount} theorems and {defCount} defs: zero sorryAx, zero custom axioms."
  : MetaM Unit)
