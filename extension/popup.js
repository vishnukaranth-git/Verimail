const scanTabBtn = document.getElementById("scanTabBtn");
const statusDetail = document.getElementById("statusDetail");

scanTabBtn.addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeTab = tabs && tabs[0];
    if (!activeTab || !activeTab.id || !String(activeTab.url || "").includes("mail.google.com")) {
      statusDetail.textContent = "Switch to an opened email tab on mail.google.com first.";
      return;
    }
    chrome.tabs.sendMessage(activeTab.id, { type: "VERIMAIL_TRIGGER_SCAN_FROM_POPUP" }, () => {
      if (chrome.runtime.lastError) {
        statusDetail.textContent = "Refresh Gmail (F5) and try scanning again.";
        return;
      }
      window.close();
    });
  });
});
