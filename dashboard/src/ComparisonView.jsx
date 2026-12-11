export default function ComparisonView({ report }) {
  const s = report.static_evidence;
  return (
    <section>
      <h3>Release N vs N−1</h3>
      <p>Hooks changed: {Object.keys(s.hooks_changed || {}).length}</p>
      <p>Dependencies added: {Object.keys(s.dependencies?.added || {}).length}</p>
      <p>New URLs: {s.indicators?.urls?.length || 0} | New IPs: {s.indicators?.ips?.length || 0}</p>
    </section>
  );
}
