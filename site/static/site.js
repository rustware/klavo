// Copy buttons: <button data-copy="ID" hidden> copies the text of #ID.
// Without JavaScript the buttons stay hidden and the command is plain, selectable text.
// If the clipboard is blocked, the button selects the text so it can be copied by hand.
(function () {
  if (!navigator.clipboard) return;
  var status = document.createElement("span");
  status.className = "visually-hidden";
  status.setAttribute("aria-live", "polite");
  document.body.appendChild(status);
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    var target = document.getElementById(button.getAttribute("data-copy"));
    if (!target) return;
    var label = button.textContent;
    button.hidden = false;
    button.setAttribute("aria-label", "Copy " + target.textContent);
    function say(text) {
      button.textContent = text;
      status.textContent = text;
      setTimeout(function () {
        button.textContent = label;
        status.textContent = "";
      }, 2000);
    }
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(target.textContent).then(
        function () { say("Copied"); },
        function () {
          // Clipboard blocked (permissions, embedded frames): select the text instead.
          window.getSelection().selectAllChildren(target);
          say("Selected");
        }
      );
    });
  });
})();
