// api client for vanthex backend

const BASE = "/api";

export async function getSampleCase() {
  const res = await fetch(`${BASE}/case/sample`);
  if (!res.ok) throw new Error(`request failed: ${res.status}`);
  return res.json();
}

export async function analyzeFiles(authLog, sysmonXml) {
  const form = new FormData();
  if (authLog) form.append("auth_log", authLog);
  if (sysmonXml) form.append("sysmon_xml", sysmonXml);
  const res = await fetch(`${BASE}/analyze`, { method: "POST", body: form });
  if (!res.ok) throw new Error(`request failed: ${res.status}`);
  return res.json();
}
