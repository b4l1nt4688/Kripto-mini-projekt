document.addEventListener("DOMContentLoaded", () => {
    const navItems = document.querySelectorAll(".nav-item");
    const sections = document.querySelectorAll(".view-section");

    navItems.forEach(item => {
        item.addEventListener("click", () => {
            const targetId = item.getAttribute("data-target");

            navItems.forEach(nav => nav.classList.remove("active"));
            sections.forEach(sec => sec.classList.remove("active"));

            item.classList.add("active");
            document.getElementById(targetId).classList.add("active");

            if (targetId === "view-db" && typeof inspectServerDatabase === "function") {
                inspectServerDatabase();
            }
        });
    });
});

function writeTerminal(title, payload, isAlert = false) {
    const terminal = document.getElementById("crypto-terminal");
    const time = new Date().toLocaleTimeString();
    const formatted = typeof payload === "object" ? JSON.stringify(payload, null, 2) : payload;
    const tag = isAlert ? "[SECURITY-ALERT]" : "[CRYPTO-OK]";
    terminal.textContent = `${tag} [${time}] ${title}\n${formatted}\n${"═".repeat(66)}\n` + terminal.textContent;
}