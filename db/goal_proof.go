package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Why a goal was marked met. The proof lives in the goal node's payload under
// "proof"; the proves edge links the same evidence node in the graph.
const (
	GoalAchieved = "achieved"  // the evidence shows the goal was reached
	GoalNotFound = "not_found" // tested to the end, the vulnerability was not there
)

// GoalProof is the planner's judgement that closed a goal.
type GoalProof struct {
	Outcome    string    `json:"outcome"`
	EvidenceID int64     `json:"evidence_id"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
}

// ErrGoalAlreadyAchieved refuses to turn an achieved goal into "not found".
var ErrGoalAlreadyAchieved = errors.New("goal already achieved")

// findingRefutedSQL is true for a finding (alias f) that does not stand: a
// person called it a false positive, or the verifier did and neither a person's
// confirmation nor a reproduced retest overrules the verifier. This is the same
// precedence the remediation board uses.
const findingRefutedSQL = `(f.status='false_positive' OR (f.verification_status='false_positive' AND f.status<>'confirmed'
 AND COALESCE((SELECT r.verdict FROM finding_retests r WHERE r.finding_id=f.id AND r.status='completed' ORDER BY r.id DESC LIMIT 1),'')<>'reproduced'))`

// FindingNodeRefuted reports whether the finding recorded for a graph node has
// been refuted. A node without a finding row is not refuted.
func (s *ExplorationStore) FindingNodeRefuted(nodeID int64) (bool, error) {
	var refuted bool
	err := s.db.QueryRow(`SELECT COALESCE(bool_and(`+findingRefutedSQL+`),false) FROM findings f WHERE f.node_id=$1`, nodeID).Scan(&refuted)
	return refuted, err
}

// ProveGoal marks a goal met, storing the judgement and the proves edge together.
func (s *ExplorationStore) ProveGoal(goalID int64, p GoalProof) error {
	if p.Outcome != GoalAchieved && p.Outcome != GoalNotFound {
		return fmt.Errorf("invalid goal outcome: %q", p.Outcome)
	}
	if p.At.IsZero() {
		p.At = time.Now().UTC()
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state, outcome string
	err = tx.QueryRow(`SELECT state, COALESCE(payload->'proof'->>'outcome','') FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='goal' FOR UPDATE`, goalID, s.expID).Scan(&state, &outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("goal %d not found", goalID)
	}
	if err != nil {
		return err
	}
	if state == "met" && outcome != GoalNotFound && p.Outcome == GoalNotFound {
		return ErrGoalAlreadyAchieved
	}
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, p.EvidenceID, RelProves, goalID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes SET state='met', blocked_reason=NULL,
payload=jsonb_set(payload,'{proof}',$1::jsonb,true), content_version=content_version+1 WHERE id=$2`, string(raw), goalID); err != nil {
		return err
	}
	return tx.Commit()
}

// reopenRefutedGoalsTx reopens every goal that was achieved on the strength of
// this finding, if the finding has been refuted. The proves edge goes with the
// judgement, so the graph stops showing the finding as proof.
func reopenRefutedGoalsTx(ctx context.Context, tx *sql.Tx, findingID int64) (int64, error) {
	res, err := tx.ExecContext(ctx, `WITH hit AS (
    SELECT g.id, f.node_id FROM findings f
    JOIN exploration_edges e ON e.src_id=f.node_id AND e.rel='proves'
    JOIN exploration_nodes g ON g.id=e.dst_id AND g.kind='goal' AND g.state='met'
    WHERE f.id=$1 AND `+findingRefutedSQL+`
      AND g.payload->'proof'->>'evidence_id'=f.node_id::text
), cut AS (
    DELETE FROM exploration_edges e USING hit WHERE e.src_id=hit.node_id AND e.dst_id=hit.id AND e.rel='proves'
)
UPDATE exploration_nodes g SET state='open', payload=g.payload-'proof', content_version=g.content_version+1
FROM hit WHERE g.id=hit.id`, findingID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// What a met goal rests on, for people reading the result.
const (
	GoalBasisVerified    = "verified"    // a finding that was verified or confirmed
	GoalBasisUnverified  = "unverified"  // a finding nobody has verified yet
	GoalBasisRefuted     = "refuted"     // a finding since refuted (goals met before proofs were kept)
	GoalBasisFact        = "fact"        // an observed fact, on a goal that names no vulnerability
	GoalBasisNotFound    = "not_found"   // tested, nothing found
	GoalBasisUnsupported = "unsupported" // a vulnerability goal met without a finding, or with no evidence at all
)

// GoalReview is a goal together with the evidence it was closed on.
type GoalReview struct {
	GoalID          int64
	Text            string
	VulnClass       string
	State           string
	Proof           GoalProof // zero when the goal is open or was met before proofs were kept
	EvidenceID      int64
	EvidenceKind    string
	EvidenceSummary string
	FindingID       int64
	refuted         bool
	verified        bool
}

// Basis classifies the evidence of a met goal; "" for any other goal.
func (g GoalReview) Basis() string {
	switch {
	case g.State != "met":
		return ""
	case g.Proof.Outcome == GoalNotFound:
		return GoalBasisNotFound
	case g.EvidenceKind == KindFinding && g.refuted:
		return GoalBasisRefuted
	case g.EvidenceKind == KindFinding && g.verified:
		return GoalBasisVerified
	case g.EvidenceKind == KindFinding:
		return GoalBasisUnverified
	case g.EvidenceKind == KindFact && strings.TrimSpace(g.VulnClass) == "":
		return GoalBasisFact
	}
	return GoalBasisUnsupported
}

// GoalReviews lists this task's goals with the evidence behind each met one.
// A goal met before proofs were kept falls back to its proves edges, a finding
// before a fact and the newest first.
func (s *ExplorationStore) GoalReviews() ([]GoalReview, error) {
	rows, err := s.db.Query(`SELECT g.id, COALESCE(g.payload->>'text',''), COALESCE(g.payload->>'vulnclass',''), g.state, g.payload->'proof',
       COALESCE(n.id,0), COALESCE(n.kind,''), COALESCE(n.payload->>'summary',''),
       COALESCE(f.id,0), COALESCE(f.refuted,false), COALESCE(f.verified,false)
FROM exploration_nodes g
LEFT JOIN LATERAL (
    SELECT src.id, src.kind, src.payload FROM exploration_edges e JOIN exploration_nodes src ON src.id=e.src_id
    WHERE g.state='met' AND e.dst_id=g.id AND e.rel='proves' AND e.exploration_id=g.exploration_id
    ORDER BY COALESCE(src.id::text=g.payload->'proof'->>'evidence_id',false) DESC, (src.kind='finding') DESC, e.created_at DESC, src.id DESC
    LIMIT 1
) n ON true
LEFT JOIN LATERAL (
    SELECT f.id, `+findingRefutedSQL+` AS refuted,
           (f.verification_status='verified' OR f.status IN ('confirmed','fixed')) AS verified
    FROM findings f WHERE f.node_id=n.id ORDER BY f.id LIMIT 1
) f ON true
WHERE g.exploration_id=$1 AND g.kind='goal' ORDER BY g.id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GoalReview
	for rows.Next() {
		var g GoalReview
		var proof []byte
		if err := rows.Scan(&g.GoalID, &g.Text, &g.VulnClass, &g.State, &proof,
			&g.EvidenceID, &g.EvidenceKind, &g.EvidenceSummary, &g.FindingID, &g.refuted, &g.verified); err != nil {
			return nil, err
		}
		if g.State == "met" && len(proof) > 0 {
			_ = json.Unmarshal(proof, &g.Proof)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
