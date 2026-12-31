import { useEffect, useRef, useState, type MutableRefObject } from "react";
import { ChevronDown, ClipboardPaste, Hand, Keyboard, LoaderCircle, Maximize, Minimize, Monitor, Play, RefreshCw, Send, Square, Undo2 } from "lucide-react";
import type RFB from "@novnc/novnc";
import { accountName, type Accounts } from "@/components/console/accounts";
import { Badge, PageHeading, Trouble, type Notify } from "@/components/console/primitives";
import { Button } from "@/components/motion/button/base";
import { errorText, PRIMARY_ACCOUNT, type ConsoleApi } from "@/lib/api";
import type { VmScreenStatus, VmScreenTask } from "@/lib/contracts";


const POLL_MS = 5_000;

// X11 keysyms for the keys the soft-keyboard bar sends directly. Printable
// Latin-1 characters use their code point as the keysym.
const KEYSYM = { backspace: 0xff08, tab: 0xff09, enter: 0xff0d, controlL: 0xffe3 };

const PUNCT_CODES: Record<string, string> = {
  " ": "Space", "-": "Minus", "_": "Minus", "=": "Equal", "+": "Equal",
  "[": "BracketLeft", "{": "BracketLeft", "]": "BracketRight", "}": "BracketRight",
  "\\": "Backslash", "|": "Backslash", ";": "Semicolon", ":": "Semicolon",
  "'": "Quote", '"': "Quote", "`": "Backquote", "~": "Backquote",
  ",": "Comma", "<": "Comma", ".": "Period", ">": "Period", "/": "Slash", "?": "Slash",
  "!": "Digit1", "@": "Digit2", "#": "Digit3", "$": "Digit4", "%": "Digit5",
  "^": "Digit6", "&": "Digit7", "*": "Digit8", "(": "Digit9", ")": "Digit0",
};

function keyCodeFor(char: string): string {
  if (/^[a-zA-Z]$/.test(char)) return `Key${char.toUpperCase()}`;
  if (/^[0-9]$/.test(char)) return `Digit${char}`;
  return PUNCT_CODES[char] ?? "";
}

function ownerLabel(kind: string) {
  if (!kind) return "—";
  if (/^(user|human|manual)$/i.test(kind)) return "手动";
  if (/^(agent|muse|ai)$/i.test(kind)) return "Muse";
  if (/^system$/i.test(kind)) return "系统";
  return kind;
}

function controlLabel(owner: string) {
  if (!owner || /^none$/i.test(owner)) return "无人控制";
  if (/^(user|human|manual|you|me)$/i.test(owner)) return "你（手动）";
  if (/^(agent|muse|ai)$/i.test(owner)) return "Muse";
  return owner;
}

function taskTime(ms: number) {
  if (!ms) return "";
  return new Date(ms).toLocaleTimeString("zh-CN", { hour12: false });
}

function VncView({ url, viewOnly, onRetry, clientRef }: {
  url: string;
  viewOnly: boolean;
  onRetry: () => void;
  clientRef: MutableRefObject<RFB | undefined>;
}) {
  const host = useRef<HTMLDivElement>(null);
  const viewOnlyRef = useRef(viewOnly);
  viewOnlyRef.current = viewOnly;
  const [state, setState] = useState<"opening" | "connected" | "lost" | "denied">("opening");

  useEffect(() => {
    if (clientRef.current) clientRef.current.viewOnly = viewOnly;
  }, [viewOnly]);

  useEffect(() => {
    const target = host.current;
    if (!target) return;
    let active = true;
    let denied = false;
    let client: RFB | undefined;
    let socket: WebSocket | undefined;
    let timer = 0;

    const lost = () => {
      if (!active || denied) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => { if (active) setState("lost"); }, 1300);
    };

    async function attach(view: HTMLDivElement) {
      const { default: Viewer } = await import("@novnc/novnc");
      if (!active) return;
      // The session token is in the URL path; the RFB stream starts at once,
      // so nothing may be sent on this socket before noVNC speaks.
      const channel = new WebSocket(url);
      socket = channel;
      channel.addEventListener("close", lost, { once: true });
      client = new Viewer(view, channel);
      clientRef.current = client;
      client.background = "#000";
      client.scaleViewport = true;
      client.showDotCursor = true;
      client.viewOnly = viewOnlyRef.current;
      client.addEventListener("connect", () => {
        window.clearTimeout(timer);
        if (active) setState("connected");
      });
      const reject = () => {
        denied = true;
        if (active) setState("denied");
        client?.disconnect();
      };
      client.addEventListener("credentialsrequired", reject);
      client.addEventListener("securityfailure", reject);
      timer = window.setTimeout(() => { client?.disconnect(); lost(); }, 15_000);
    }

    void attach(target).catch(lost);
    return () => {
      active = false;
      window.clearTimeout(timer);
      client?.disconnect();
      socket?.close();
      clientRef.current = undefined;
      target.replaceChildren();
    };
  }, [url, clientRef]);

  return <>
    <div className="vm-screen-view" ref={host} role="group" aria-label="VM 画面" />
    {state !== "connected" && <div className="vm-screen-overlay" role="status">
      {state === "lost" || state === "denied" ? <>
        {state === "denied" ? "画面连接被拒绝，请重新开始查看" : "画面连接已断开"}
        <Button size="sm" variant="outline" onClick={onRetry}>
          <RefreshCw size={15} />重新连接
        </Button>
      </> : <><LoaderCircle size={17} className="motion-safe:animate-spin" />正在连接 VM 画面</>}
    </div>}
  </>;
}

export function VmScreenPage({ api, notify, accounts }: {
  api: ConsoleApi;
  notify: Notify;
  accounts: Accounts;
}) {
  const [status, setStatus] = useState<VmScreenStatus>();
  const [loadError, setLoadError] = useState("");
  const [viewing, setViewing] = useState(false);
  const [sessionToken, setSessionToken] = useState("");
  const [epoch, setEpoch] = useState(0);
  const [takenOver, setTakenOver] = useState(false);
  const [closeBrowser, setCloseBrowser] = useState(false);
  const [clipboardText, setClipboardText] = useState("");
  const [busy, setBusy] = useState("");
  const [fullscreen, setFullscreen] = useState(false);
  const [keyboardOpen, setKeyboardOpen] = useState(false);
  const [keyboardText, setKeyboardText] = useState("");
  const stageRef = useRef<HTMLDivElement>(null);
  const clientRef = useRef<RFB | undefined>(undefined);
  const keyboardInputRef = useRef<HTMLInputElement>(null);
  const composingRef = useRef(false);
  const suppressChangeRef = useRef("");
  const sendQueueRef = useRef<Promise<void>>(Promise.resolve());

  const active = status?.active ?? false;
  const accountLabel = accounts.current
    ? accountName(accounts.current)
    : status?.account_id || (api.accountId === PRIMARY_ACCOUNT ? "初始账号" : api.accountId);

  // Polling only refreshes the readouts; the live socket keeps the token it
  // connected with, so a rotated token in a status reply must not reconnect it.
  function applyStatus(next: VmScreenStatus, adoptToken = false) {
    setStatus(next);
    if (!next.active) {
      setViewing(false);
      setSessionToken("");
      setTakenOver(false);
    } else if (adoptToken && next.session_token) {
      setSessionToken(next.session_token);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    api.vmScreenStatus(controller.signal).then((next) => {
      if (!controller.signal.aborted) applyStatus(next);
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setLoadError(errorText(error, "读取 VM 画面状态失败。"));
    });
    return () => controller.abort();
    // applyStatus only writes state; the account-scoped api identifies the page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      api.vmScreenStatus().then((next) => applyStatus(next)).catch(() => {});
    }, POLL_MS);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, active]);

  // Fullscreen is a CSS mode first (fixed, full-viewport) because iPhone
  // Safari has no element Fullscreen API; where the API exists we also ask
  // the browser for real fullscreen on the same stage. noVNC watches its
  // container with a ResizeObserver, so scaleViewport re-fits on toggle,
  // rotation and window resize without reconnecting.
  function enterFullscreen() {
    setFullscreen(true);
    const stage = stageRef.current;
    try {
      const request = stage?.requestFullscreen?.();
      if (request) {
        void request.then(() => {
          const orientation = window.screen?.orientation as
            | (ScreenOrientation & { lock?: (value: string) => Promise<void> })
            | undefined;
          void orientation?.lock?.("landscape").catch(() => {});
        }).catch(() => {});
      }
    } catch { /* CSS fullscreen still applies */ }
  }

  function exitFullscreen() {
    setFullscreen(false);
    try {
      if (document.fullscreenElement) void document.exitFullscreen().catch(() => {});
    } catch { /* already out */ }
  }

  useEffect(() => {
    if (!fullscreen) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") exitFullscreen();
    };
    // Esc in native fullscreen exits the browser mode; mirror that in CSS.
    const onNativeChange = () => {
      if (!document.fullscreenElement) setFullscreen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("fullscreenchange", onNativeChange);
    const nudge = window.setTimeout(() => window.dispatchEvent(new Event("resize")), 60);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("fullscreenchange", onNativeChange);
      window.clearTimeout(nudge);
      window.dispatchEvent(new Event("resize"));
    };
    // exitFullscreen only writes state and calls the Fullscreen API.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fullscreen]);

  useEffect(() => {
    if (!viewing) setKeyboardOpen(false);
    if (!viewing && fullscreen) exitFullscreen();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [viewing, fullscreen]);

  async function start(taskId?: string) {
    if (busy) return;
    setBusy(taskId ? `task:${taskId}` : "start");
    setLoadError("");
    try {
      const next = await api.vmScreenStart(taskId);
      applyStatus(next, true);
      if (next.active && next.session_token) {
        setTakenOver(false);
        setEpoch((value) => value + 1);
        setViewing(true);
      } else {
        notify({ title: "当前没有可查看的 VM 画面", status: "info" });
      }
    } catch (error) {
      notify({ title: "开始查看失败", description: errorText(error), status: "error" });
    } finally {
      setBusy("");
    }
  }

  async function refresh() {
    if (busy) return;
    setBusy("refresh");
    setLoadError("");
    try {
      applyStatus(await api.vmScreenStatus());
    } catch (error) {
      setLoadError(errorText(error, "读取 VM 画面状态失败。"));
    } finally {
      setBusy("");
    }
  }

  async function takeover() {
    if (busy) return;
    setBusy("takeover");
    try {
      applyStatus(await api.vmScreenTakeover(), true);
      setTakenOver(true);
      notify({ title: "已接管控制", description: "现在可以直接在画面中操作。", status: "success" });
    } catch (error) {
      notify({ title: "接管失败", description: errorText(error), status: "error" });
    } finally {
      setBusy("");
    }
  }

  async function release() {
    if (busy) return;
    setBusy("release");
    try {
      applyStatus(await api.vmScreenRelease(closeBrowser), true);
      setTakenOver(false);
      notify({
        title: closeBrowser ? "已释放并关闭浏览器" : "已释放控制",
        status: "success",
      });
    } catch (error) {
      notify({ title: "释放失败", description: errorText(error), status: "error" });
    } finally {
      setBusy("");
    }
  }


  // Soft-keyboard bar: iOS Safari never raises the keyboard for the noVNC
  // canvas, so a real input is focused inside the tap gesture instead.
  // ASCII goes key-by-key through RFB; anything else (Chinese etc.) rides
  // the clipboard channel and is pasted with Ctrl+V, because RFB keysyms
  // cannot carry it reliably.
  function sendKeysym(keysym: number, code: string) {
    clientRef.current?.sendKey(keysym, code || null);
  }

  function enqueueSend(job: () => Promise<void>) {
    sendQueueRef.current = sendQueueRef.current.then(job).catch((error: unknown) => {
      notify({ title: "发送输入失败", description: errorText(error), status: "error" });
    });
  }

  function sendTypedText(text: string) {
    if (!text) return;
    enqueueSend(async () => {
      let pasteRun = "";
      const flushPaste = async () => {
        if (!pasteRun) return;
        const run = pasteRun;
        pasteRun = "";
        await api.vmScreenClipboard(run);
        await new Promise((resolve) => window.setTimeout(resolve, 80));
        clientRef.current?.sendKey(KEYSYM.controlL, "ControlLeft", true);
        sendKeysym(0x76, "KeyV");
        clientRef.current?.sendKey(KEYSYM.controlL, "ControlLeft", false);
      };
      for (const char of text) {
        const code = char.codePointAt(0) ?? 0;
        if (char === "\n" || char === "\r") {
          await flushPaste();
          sendKeysym(KEYSYM.enter, "Enter");
        } else if (char === "\t") {
          await flushPaste();
          sendKeysym(KEYSYM.tab, "Tab");
        } else if (code >= 0x20 && code <= 0x7e) {
          await flushPaste();
          sendKeysym(code, keyCodeFor(char));
        } else {
          pasteRun += char;
        }
      }
      await flushPaste();
    });
  }

  function openKeyboard() {
    // Focus must happen synchronously in the tap handler or iOS refuses
    // to raise the soft keyboard; the input is always mounted for this.
    keyboardInputRef.current?.focus({ preventScroll: true });
    setKeyboardOpen(true);
    if (!takenOver && active) void takeover();
  }

  function closeKeyboard() {
    keyboardInputRef.current?.blur();
    setKeyboardOpen(false);
  }

  // Keep the bar above the iOS keyboard: the layout viewport does not
  // shrink, only the visual viewport does.
  useEffect(() => {
    if (!keyboardOpen) return;
    const viewport = window.visualViewport;
    const stage = stageRef.current;
    if (!viewport || !stage) return;
    const update = () => {
      const covered = Math.max(0, window.innerHeight - viewport.height - viewport.offsetTop);
      stage.style.setProperty("--vm-keyboard-offset", `${covered}px`);
    };
    update();
    viewport.addEventListener("resize", update);
    viewport.addEventListener("scroll", update);
    return () => {
      viewport.removeEventListener("resize", update);
      viewport.removeEventListener("scroll", update);
      stage.style.removeProperty("--vm-keyboard-offset");
    };
  }, [keyboardOpen]);

  async function sendClipboard() {
    if (busy || !clipboardText) return;
    setBusy("clipboard");
    try {
      const result = await api.vmScreenClipboard(clipboardText);
      notify({
        title: "已发送到 VM 剪贴板",
        description: `${result.length} 个字符，在 VM 中粘贴即可。`,
        status: "success",
      });
    } catch (error) {
      notify({ title: "发送剪贴板失败", description: errorText(error), status: "error" });
    } finally {
      setBusy("");
    }
  }

  const tasks = status?.tasks ?? [];
  const aspect = status && status.width > 0 && status.height > 0
    ? `${status.width} / ${status.height}` : undefined;

  return (
    <div className="page vm-screen-page">
      <PageHeading title="VM 画面">
        <Badge tone={active ? "success" : "neutral"}>{active ? "画面运行中" : "未运行"}</Badge>
        <Button variant="outline" size="sm" className="action-button"
          onClick={() => void refresh()} disabled={!!busy}>
          <RefreshCw size={15} className={busy === "refresh" ? "motion-safe:animate-spin" : ""} />刷新状态
        </Button>
        <Button variant="outline" size="sm" className="action-button"
          onClick={enterFullscreen} disabled={!viewing}>
          <Maximize size={15} />全屏
        </Button>
        {viewing
          ? <Button variant="outline" size="sm" className="action-button" onClick={() => setViewing(false)}>
              <Square size={15} />停止查看
            </Button>
          : <Button variant="primary" size="sm" className="action-button"
              onClick={() => void start()} disabled={!!busy}>
              {busy === "start"
                ? <><LoaderCircle size={15} className="motion-safe:animate-spin" />正在打开…</>
                : <><Play size={15} />开始查看</>}
            </Button>}
      </PageHeading>

      {!!loadError && <Trouble retry={() => void refresh()}>{loadError}</Trouble>}

      <div className="vm-screen-layout">
        <div className="vm-screen-main">
          <div className="vm-screen-stage" ref={stageRef}
            data-fullscreen={fullscreen || undefined}>
          <section className="vm-screen"
            style={!fullscreen && aspect ? { aspectRatio: aspect } : undefined}
            aria-label="VM 画面区域">
            {viewing && sessionToken
              ? <VncView key={`${epoch}:${sessionToken}`} url={api.vmScreenWsUrl(sessionToken)}
                  viewOnly={!takenOver} clientRef={clientRef}
                  onRetry={() => void start(status?.task_id || undefined)} />
              : <div className="vm-screen-empty">
                  <span className="empty-icon"><Monitor size={22} /></span>
                  <p>{active
                    ? "VM 画面已就绪，点击「开始查看」连接。"
                    : "尚未开始查看。点击「开始查看」打开当前账号的 VM 画面。"}</p>
                  <Button variant="primary" size="sm" className="action-button"
                    onClick={() => void start()} disabled={!!busy}>
                    {busy === "start"
                      ? <><LoaderCircle size={15} className="motion-safe:animate-spin" />正在打开…</>
                      : <><Play size={15} />开始查看</>}
                  </Button>
                </div>}
          </section>
          {viewing && <div className="vm-screen-fsbar" role="toolbar" aria-label="全屏工具栏">
            {fullscreen && <>
              <button type="button" className="vm-screen-fsbtn"
                onClick={() => void takeover()} disabled={!active || takenOver || !!busy}>
                <Hand size={16} />{takenOver ? "已接管" : "接管"}
              </button>
              <button type="button" className="vm-screen-fsbtn"
                onClick={() => void release()} disabled={!active || !!busy}>
                <Undo2 size={16} />释放
              </button>
            </>}
            <button type="button" className="vm-screen-fsbtn"
              onClick={keyboardOpen ? closeKeyboard : openKeyboard}
              aria-label={keyboardOpen ? "收起键盘" : "打开键盘"}>
              <Keyboard size={16} />键盘
            </button>
            <button type="button" className="vm-screen-fsbtn"
              onClick={fullscreen ? exitFullscreen : enterFullscreen}
              aria-label={fullscreen ? "退出全屏" : "全屏查看"}>
              {fullscreen ? <><Minimize size={16} />退出全屏</> : <><Maximize size={16} />全屏</>}
            </button>
          </div>}
          {viewing && <div className="vm-keyboard-bar" data-open={keyboardOpen || undefined}>
            <input ref={keyboardInputRef} className="vm-keyboard-input" type="text"
              value={keyboardText} placeholder="输入直接发送到 VM，中文自动粘贴"
              aria-label="发送键盘输入到 VM"
              autoCapitalize="none" autoCorrect="off" autoComplete="off" spellCheck={false}
              enterKeyHint="send"
              onCompositionStart={() => { composingRef.current = true; }}
              onCompositionEnd={(event) => {
                composingRef.current = false;
                const text = event.data;
                suppressChangeRef.current = text;
                setKeyboardText("");
                sendTypedText(text);
              }}
              onBeforeInput={(event) => {
                const inputType = (event.nativeEvent as InputEvent).inputType;
                if (composingRef.current) return;
                if (inputType === "deleteContentBackward" && !keyboardText) {
                  event.preventDefault();
                  sendKeysym(KEYSYM.backspace, "Backspace");
                } else if (inputType === "insertLineBreak" || inputType === "insertParagraph") {
                  event.preventDefault();
                  sendKeysym(KEYSYM.enter, "Enter");
                }
              }}
              onKeyDown={(event) => {
                if (composingRef.current) return;
                if (event.key === "Backspace" && !keyboardText) {
                  event.preventDefault();
                  sendKeysym(KEYSYM.backspace, "Backspace");
                } else if (event.key === "Enter") {
                  event.preventDefault();
                  sendKeysym(KEYSYM.enter, "Enter");
                } else if (event.key === "Tab") {
                  event.preventDefault();
                  sendKeysym(KEYSYM.tab, "Tab");
                }
              }}
              onChange={(event) => {
                const value = event.target.value;
                if (composingRef.current) {
                  setKeyboardText(value);
                  return;
                }
                if (suppressChangeRef.current && value === suppressChangeRef.current) {
                  suppressChangeRef.current = "";
                  setKeyboardText("");
                  return;
                }
                suppressChangeRef.current = "";
                setKeyboardText("");
                sendTypedText(value);
              }} />
            <button type="button" className="vm-keyboard-close" onClick={closeKeyboard}
              aria-label="收起键盘">
              <ChevronDown size={18} />收起
            </button>
          </div>}
          </div>

          <section className="panel vm-screen-controls" aria-label="画面控制">
            <div className="vm-screen-control-row">
              <Button variant={takenOver ? "outline" : "primary"} size="sm" className="action-button"
                onClick={() => void takeover()} disabled={!active || takenOver || !!busy}>
                <Hand size={15} />{busy === "takeover" ? "接管中…" : takenOver ? "已接管" : "接管控制"}
              </Button>
              <Button variant="outline" size="sm" className="action-button"
                onClick={() => void release()} disabled={!active || !!busy}>
                <Undo2 size={15} />{busy === "release" ? "释放中…" : "释放控制"}
              </Button>
              <Button variant="outline" size="sm" className="action-button"
                onClick={keyboardOpen ? closeKeyboard : openKeyboard} disabled={!viewing}>
                <Keyboard size={15} />{keyboardOpen ? "收起键盘" : "键盘输入"}
              </Button>
              <label className="vm-screen-checkbox">
                <input type="checkbox" checked={closeBrowser} disabled={!active || !!busy}
                  onChange={(event) => setCloseBrowser(event.target.checked)} />
                释放时关闭浏览器
              </label>
            </div>
            <p className="vm-screen-hint">
              {takenOver
                ? "你正在控制画面：点击画面操作鼠标，点「键盘输入」在手机上打字（中文自动粘贴）；用完请释放控制。"
                : "当前为只读观看。接管后才能在画面中操作；停止查看只断开本页画面，不关闭 VM 浏览器。"}
            </p>
          </section>

          <section className="panel vm-screen-clipboard" aria-label="剪贴板">
            <label htmlFor="vm-clipboard-text">
              <ClipboardPaste size={15} aria-hidden="true" />发送文本到 VM 剪贴板
            </label>
            <textarea id="vm-clipboard-text" rows={3} value={clipboardText}
              placeholder="把要粘贴到 VM 的文本写在这里，发送后在 VM 中按 Ctrl+V 粘贴。"
              disabled={!active || busy === "clipboard"}
              onChange={(event) => setClipboardText(event.target.value)} />
            <div className="vm-screen-clipboard-actions">
              <span className="vm-screen-hint">{active ? `${clipboardText.length} 个字符` : "画面运行后可用"}</span>
              <Button variant="primary" size="sm" className="action-button"
                onClick={() => void sendClipboard()}
                disabled={!active || !clipboardText || !!busy}>
                <Send size={15} />{busy === "clipboard" ? "发送中…" : "发送"}
              </Button>
            </div>
          </section>
        </div>

        <aside className="vm-screen-side">
          <section className="panel vm-screen-meta" aria-label="画面状态">
            <h2>当前状态</h2>
            <dl>
              <div><dt>账号</dt><dd>{accountLabel}</dd></div>
              <div><dt>控制者</dt><dd>{status ? controlLabel(status.control_owner) : "—"}</dd></div>
              <div><dt>页面标题</dt><dd>{status?.page_title || "—"}</dd></div>
              <div>
                <dt>当前 URL</dt>
                <dd className="vm-screen-url" title={status?.current_url || undefined}>
                  {status?.current_url || "—"}
                </dd>
              </div>
              <div>
                <dt>分辨率</dt>
                <dd>{status && status.width > 0 ? `${status.width} × ${status.height}` : "—"}</dd>
              </div>
              <div>
                <dt>任务</dt>
                <dd className="vm-screen-url" title={status?.task_id || undefined}>
                  {status?.task_id || "—"}
                </dd>
              </div>
            </dl>
          </section>

          <section className="panel vm-screen-tasks" aria-label="任务列表">
            <h2>任务{tasks.length ? `（${tasks.length}）` : ""}</h2>
            {tasks.length
              ? <div className="vm-task-list">
                  {tasks.map((task) => (
                    <TaskRow key={task.task_id} task={task}
                      current={!!status?.task_id && task.task_id === status.task_id}
                      busy={busy === `task:${task.task_id}`}
                      disabled={!!busy}
                      onSelect={() => void start(task.task_id)} />
                  ))}
                </div>
              : <p className="vm-screen-hint">暂无任务。开始查看后，这里会列出可切换的任务。</p>}
          </section>
        </aside>
      </div>
    </div>
  );
}

function TaskRow({ task, current, busy, disabled, onSelect }: {
  task: VmScreenTask;
  current: boolean;
  busy: boolean;
  disabled: boolean;
  onSelect: () => void;
}) {
  return (
    <button type="button" className="vm-task" data-current={current || undefined}
      disabled={disabled} onClick={onSelect}
      aria-current={current ? "true" : undefined}
      title={task.current_url || task.task_id}>
      <span className="vm-task-head">
        <strong>{task.page_title || task.domain || task.task_id}</strong>
        {current && <Badge tone="success">当前</Badge>}
        {busy && <LoaderCircle size={14} className="motion-safe:animate-spin" aria-hidden="true" />}
      </span>
      <span className="vm-task-url">{task.current_url || task.domain || "—"}</span>
      <span className="vm-task-meta">
        {ownerLabel(task.owner_kind)} · {controlLabel(task.control_owner)}
        {task.width > 0 && ` · ${task.width} × ${task.height}`}
        {task.updated_at_ms > 0 && ` · ${taskTime(task.updated_at_ms)}`}
      </span>
    </button>
  );
}
