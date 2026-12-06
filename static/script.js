async function analyzeContent() {
  const input = document.getElementById("contentInput");
  const type = document.getElementById("contentType").value;
  const button = document.getElementById("analyzeBtn");
  const error = document.getElementById("errorMessage");
  const resultSection = document.getElementById("resultSection");
  const content = input.value.trim();

  error.textContent = "";
  if (!content) {
    error.textContent = "Please paste something to analyze first.";
    input.focus();
    return;
  }

  button.disabled = true;
  button.querySelector("span").textContent = "Analyzing...";
  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: content, content_type: type })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Analysis failed.");

    document.getElementById("scoreValue").textContent = data.score;
    document.getElementById("scoreTitle").textContent = data.status + " indicator";
    document.getElementById("recommendation").textContent = data.recommendation;
    document.getElementById("disclaimer").textContent = data.disclaimer;

    const badge = document.getElementById("statusBadge");
    badge.textContent = data.status;
    badge.className = "status-badge " + (
      data.score >= 60 ? "high" : data.score >= 25 ? "medium" : "low"
    );

    document.getElementById("meterFill").style.width = data.score + "%";
    const list = document.getElementById("reasonList");
    list.replaceChildren();
    data.reasons.forEach(reason => {
      const item = document.createElement("li");
      item.textContent = reason;
      list.appendChild(item);
    });

    resultSection.classList.remove("hidden");
    resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    error.textContent = err.message || "Could not connect to the server. Please try again.";
  } finally {
    button.disabled = false;
    button.querySelector("span").textContent = "Analyze for scams";
  }
}
