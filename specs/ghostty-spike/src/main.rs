mod pane;

use std::io::{self, BufRead, Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ghostty_vt::{key::Key, terminal};
use pane::Pane;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use ratatui::{layout::Rect, widgets::Block};

// A fixed child, never a shell. Report the size the child actually sees.
fn echo() -> Result<()> {
    println!("\x1b[1;38;2;44;200;150mBee 界 e\u{301}\x1b[0m");
    for line in io::stdin().lock().lines() {
        let (cols, rows) = crossterm::terminal::size()?;
        println!("received [{}x{}] {}", cols, rows, line?);
    }
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--echo") {
        return echo();
    }
    let mut ui = ratatui::init();
    let result = run(&mut ui);
    ratatui::restore();
    result
}

fn run(ui: &mut ratatui::DefaultTerminal) -> Result<()> {
    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut command = CommandBuilder::new(std::env::current_exe()?);
    command.arg("--echo");
    let mut reader = pair.master.try_clone_reader()?;
    let mut writer = pair.master.take_writer()?;
    let mut child = pair.slave.spawn_command(command)?;
    drop(pair.slave);
    let (tx, rx) = mpsc::sync_channel(8);
    let reader_thread = std::thread::spawn(move || {
        let mut chunk = [0; 4096];
        while let Ok(n @ 1..) = reader.read(&mut chunk) {
            if tx.send(chunk[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let result = (|| -> Result<()> {
        let mut pane = Pane::new(80, 24)?;
        let mut size = None;
        let mut dirty = true;
        loop {
            for chunk in rx.try_iter().take(8) {
                pane.vt.vt_write(&chunk);
                for effect in pane.vt.events() {
                    if let terminal::Event::PtyWrite(bytes) = effect {
                        writer.write_all(&bytes)?;
                    }
                }
                dirty = true;
            }
            if dirty {
                ui.try_draw(|frame| -> io::Result<()> {
                    let border =
                        Block::bordered().title(" Bee · PTY echo │ Enter sends │ Esc exits ");
                    let area = border.inner(frame.area());
                    frame.render_widget(border, frame.area());
                    if area.is_empty() {
                        return Ok(());
                    }
                    let Rect {
                        width: cols,
                        height: rows,
                        ..
                    } = area;
                    if size != Some((cols, rows)) {
                        pair.master
                            .resize(PtySize {
                                cols,
                                rows,
                                pixel_width: 0,
                                pixel_height: 0,
                            })
                            .map_err(io::Error::other)?;
                        pane.vt.resize(cols, rows, 0, 0).map_err(io::Error::other)?;
                        size = Some((cols, rows));
                    }
                    if let Some(cursor) = pane
                        .draw(area, frame.buffer_mut())
                        .map_err(io::Error::other)?
                    {
                        frame.set_cursor_position(cursor);
                    }
                    Ok(())
                })?;
                dirty = false;
            }
            if child.try_wait()?.is_some() {
                anyhow::bail!("echo child exited");
            }
            if !event::poll(Duration::from_millis(16))? {
                continue;
            }
            match event::read()? {
                Event::Resize(..) => dirty = true,
                Event::Key(k) if k.kind != KeyEventKind::Release => {
                    let (key, text) = match k.code {
                        KeyCode::Esc => break,
                        KeyCode::Enter => (Key::Enter, None),
                        KeyCode::Backspace => (Key::Backspace, None),
                        KeyCode::Char(c) if !c.is_control() => (Key::Unidentified, Some(c)),
                        _ => continue,
                    };
                    writer.write_all(&pane.encode(key, text)?)?;
                    writer.flush()?;
                }
                _ => {}
            }
        }
        Ok(())
    })();
    drop(rx);
    drop(writer);
    let _ = child.kill();
    child.wait()?;
    drop(pair.master);
    reader_thread.join().expect("PTY reader panicked");
    result
}
