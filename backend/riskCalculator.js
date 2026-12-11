function calculateRisk(ports, vulns) {
    let score = 0;
    let level = 'Low';
    let recommendations = [];

    // 1. Evaluare vulnerabilități (CVE-uri)
    if (vulns && vulns.length > 0) {
        score += 50 + (vulns.length * 5); // Scor de bază mare dacă există CVE-uri
        recommendations.push(`CRITICAL: ${vulns.length} known vulnerability/vulnerabilities (CVE) found. Immediate patching is required.`);
    }

    // 2. Evaluate publicly exposed risky ports
    const riskyPorts = {
        22: 'SSH (22) exposed. Recommendation: Restrict access to management IP addresses or use a VPN.',
        23: 'Telnet (23) exposed. Recommendation: This is an insecure plaintext protocol. Disable it and use SSH.',
        3389: 'RDP (3389) exposed. Recommendation: Major ransomware risk. Hide it behind a VPN.',
        445: 'SMB (445) exposed. Recommendation: Block public access with the firewall.',
        1433: 'SQL Server (1433) exposed. Recommendation: Do not expose databases to the internet.',
        3306: 'MySQL (3306) exposed. Recommendation: Restrict public access.',
        27017: 'MongoDB (27017) exposed. Recommendation: Review authentication settings and block external traffic.'
    };

    if (ports && ports.length > 0) {
        ports.forEach(port => {
            if (riskyPorts[port]) {
                score += 20;
                recommendations.push(riskyPorts[port]);
            }
        });
    }

    // 3. Normalizare scor și nivel
    score = Math.min(score, 100); // Scorul maxim este 100

    if (score === 0) {
        level = 'Secure';
        recommendations.push('No high-risk ports or public vulnerabilities were found.');
    } else if (score < 40) {
        level = 'Low';
    } else if (score < 75) {
        level = 'Medium';
    } else {
        level = 'Critical';
    }

    return { score, level, recommendations };
}

module.exports = calculateRisk;