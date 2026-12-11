import EvidenceReport from "./EvidenceReport.jsx";
import ComparisonView from "./ComparisonView.jsx";

export default function PackageDetails({ report, onBack }) {
  return (
    <div>
      <button onClick={onBack}>← Back</button>
      <h2>{report.package} @ {report.version} ({report.ecosystem})</h2>
      <h3>Verdict: {report.verdict.decision.toUpperCase()} (score {report.verdict.score})</h3>
      <ComparisonView report={report} />
      <EvidenceReport report={report} />
    </div>
  );
}
