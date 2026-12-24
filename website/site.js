// Adds a Copy button to each install command. The page works fully without JavaScript.
for (const pre of document.querySelectorAll(".steps pre")) {
  const box = document.createElement("div");
  const button = document.createElement("button");
  box.className = "code";
  button.type = "button";
  button.textContent = "Copy";
  button.setAttribute("aria-live", "polite");
  pre.replaceWith(box);
  box.append(pre, button);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(pre);
      button.textContent = "Selected";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
}

// Lets visitors fix the demo project. Counts are from real scans of each file before and after its fix.
{
  const fixes = {
    settings: { found: 1, blocks: true, code: ['import os', 'GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]'],
      note: "Now read from the environment. Revoke the old token too" },
    packages: { found: 20, blocks: true, code: ["requests==2.34.2", "certifi==2026.11.20", "idna==3.22"],
      note: "20 findings gone after three version changes" },
    code: { found: 3, blocks: true, code: ['subprocess.call(["report", "--daily"])'],
      note: "No shell, and no user input in the command" },
    docker: { found: 2, blocks: false, code: ["FROM python:3.13-slim", "USER nobody"],
      note: "Pinned, and no longer runs as root" },
  };
  const sheet = document.querySelector(".sheet");
  const caption = sheet.querySelector("figcaption");
  const verdict = caption.querySelector("strong");
  const count = caption.querySelector(".count");
  const fixed = new Set();
  const rows = [];

  const makeButton = (text, onClick) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = text;
    button.addEventListener("click", onClick);
    return button;
  };

  const update = () => {
    for (const row of rows) row.show(fixed.has(row.key));
    const open = Object.entries(fixes).filter(([key]) => !fixed.has(key)).map(([, fix]) => fix);
    const left = open.reduce((sum, fix) => sum + fix.found, 0);
    const failed = open.some((fix) => fix.blocks);
    sheet.classList.toggle("passed", !failed);
    verdict.textContent = failed ? "Policy: failed" : "Policy: passed";
    if (failed) count.textContent = `${left} findings left. Exit code 1.`;
    else if (left) count.textContent = `${left} minor findings left, which don’t block. Exit code 0.`;
    else count.textContent = "No findings. Exit code 0.";
    if (!fixed.size) count.textContent = "26 findings in 4 files. Exit code 1.";
    all.textContent = fixed.size === rows.length ? "Start again" : "Fix all";
  };

  for (const file of sheet.querySelectorAll("[data-demo]")) {
    const key = file.dataset.demo;
    const pre = file.querySelector("pre");
    const note = file.querySelector("p");
    const before = { pre: [...pre.childNodes], note: [...note.childNodes] };
    const name = file.querySelector("h2").textContent;
    const button = makeButton("Fix it", () => {
      if (!fixed.delete(key)) fixed.add(key);
      update();
    });
    file.append(button);
    rows.push({ key, show(isFixed) {
      file.classList.toggle("fixed", isFixed);
      button.textContent = isFixed ? "Undo" : "Fix it";
      button.setAttribute("aria-label", `${isFixed ? "Undo the fix in" : "Fix"} ${name}`);
      if (!isFixed) {
        pre.replaceChildren(...before.pre);
        note.replaceChildren(...before.note);
        return;
      }
      const mark = document.createElement("mark");
      mark.textContent = fixes[key].code.join("\n");
      const label = document.createElement("b");
      label.textContent = "Fixed";
      pre.replaceChildren(mark);
      note.replaceChildren(label, ` ${fixes[key].note}`);
    } });
  }

  const bar = document.createElement("div");
  bar.className = "try";
  const hint = document.createElement("span");
  hint.textContent = "Try it: fix the files and watch the result";
  const all = makeButton("Fix all", () => {
    if (fixed.size === rows.length) fixed.clear();
    else for (const row of rows) fixed.add(row.key);
    update();
  });
  bar.append(hint, all);
  sheet.prepend(bar);
  caption.setAttribute("aria-live", "polite");
  update();
}
