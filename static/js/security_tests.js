async function runAttackTest(type) {
    const res = await fetch(`/api/security/${type}`, { method: "POST" });
    const result = await res.json();
    writeTerminal(`TÁMADÁS SZIMULÁCIÓ: ${type.toUpperCase()}`, result, true);
}

async function inspectServerDatabase() {
    const res = await fetch("/api/security/server-leak");
    const data = await res.json();
    document.getElementById("db-output").textContent = JSON.stringify(data, null, 2);
    writeTerminal("Szerver nyilvános kulcstár ellenőrizve", data);
}