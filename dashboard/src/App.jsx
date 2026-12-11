import { useState } from "react";
import Dashboard from "./Dashboard.jsx";
import PackageDetails from "./PackageDetails.jsx";

export default function App() {
  const [selected, setSelected] = useState(null);
  return selected
    ? <PackageDetails report={selected} onBack={() => setSelected(null)} />
    : <Dashboard onSelect={setSelected} />;
}
