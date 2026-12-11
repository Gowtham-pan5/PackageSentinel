import { useState } from "react";

export default function Dashboard({ onSelect }) {
  const [form, setForm] = useState({ ecosystem: "npm", package: "", version: "" });
  const [error, setError] = useState(null);

  const scan = async () => {
    setError(null);
    try {
      const res = await fetch("/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      if (!res.ok) throw new Error(await res.text());
      onSelect(await res.json());
    } catch (e) { setError(e.message); }
  };

  return (
    <div>
      <h1>PackageSentinel</h1>
      <select value={form.ecosystem} onChange={e => setForm({ ...form, ecosystem: e.target.value })}>
        <option value="npm">npm</option><option value="pypi">PyPI</option>
      </select>
      <input placeholder="package" value={form.package} onChange={e => setForm({ ...form, package: e.target.value })} />
      <input placeholder="version" value={form.version} onChange={e => setForm({ ...form, version: e.target.value })} />
      <button onClick={scan}>Scan</button>
      {error && <p style={{ color: "crimson" }}>{error}</p>}
    </div>
  );
}
