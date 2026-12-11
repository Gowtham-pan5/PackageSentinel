export default function EvidenceReport({ report }) {
  return (
    <section>
      <h3>Evidence</h3>
      <ul>
        {report.verdict.rule_hits.map(h => <li key={h.rule}>{h.rule} (weight {h.weight})</li>)}
      </ul>
      <pre>{JSON.stringify(report.static_evidence, null, 2)}</pre>
      <pre>{JSON.stringify(report.runtime_evidence, null, 2)}</pre>
    </section>
  );
}
