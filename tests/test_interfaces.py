# BFCrypt 1.0 — Миньковская К. М.
"""Проверки CLI, GUI и адаптера хранилища (mock вместо системного backend)."""
import contextlib
import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import cli
import keys
from core import parse_key, encrypt_bytes, decrypt_bytes


class Interfaces(unittest.TestCase):
    def test_keyring_adapter(self):
        fake = MagicMock(); fake.get_keyring.return_value.priority = 1
        store = {}
        fake.set_password.side_effect = lambda service, name, value: store.__setitem__(name, value)
        fake.get_password.side_effect = lambda service, name: store.get(name)
        fake.delete_password.side_effect = lambda service, name: store.pop(name)
        with patch.dict(sys.modules, {'keyring': fake}):
            k = keys.generate(); name = keys.save(k)
            self.assertEqual(keys.load(name), k)
            keys.remove(name)
            with self.assertRaises(ValueError): keys.load(name)
            fake.get_keyring.return_value.priority = 0
            with self.assertRaises(ValueError): keys.backend()

    def test_cli(self):
        def run(args, values=()):
            with patch.object(sys, 'argv', ['cli.py', *args]), patch('getpass.getpass', side_effect=values), contextlib.redirect_stdout(io.StringIO()) as out:
                status = cli.main()
                return status, out.getvalue()
        k='A1'*16; new='A2'*16
        self.assertIn('4',run(['selftest'])[1]); status, value=run(['genkey','--bits','128']); self.assertEqual(status,0); self.assertEqual(len(parse_key(value)),16)
        with tempfile.TemporaryDirectory() as t:
            a,b,c,d,e=[str(Path(t)/x) for x in 'abcde']; Path(a).write_bytes(b'Hello\0')
            self.assertEqual(run(['encrypt',a,b],[k])[0],0)
            self.assertEqual(run(['decrypt',b,c],[k])[0],0); self.assertEqual(Path(c).read_bytes(),Path(a).read_bytes())
            self.assertEqual(run(['rotate',b,d],[k,new])[0],0)
            self.assertEqual(run(['decrypt',d,e],[new])[0],0); self.assertEqual(Path(e).read_bytes(),Path(a).read_bytes())
            self.assertEqual(run(['decrypt',b,e],[new])[0],1)
            with patch('keys.save',return_value='demoid'): self.assertIn('demoid',run(['genkey','--store'])[1])

    def test_gui(self):
        import tkinter as tk
        from app import App
        try: root=tk.Tk()
        except tk.TclError: self.skipTest('Нет графического дисплея')
        try:
            a=App(root); root.update(); a.gen(); k=a.key.get(); a.example(); plain=a.source.get('1.0','end-1c')
            a.text_op(False); cipher=a.result.get('1.0','end-1c'); self.assertEqual(decrypt_bytes(bytes.fromhex(cipher),parse_key(k)).decode(),plain)
            a.transfer(); a.text_op(True); self.assertEqual(a.result.get('1.0','end-1c'),plain)
            a.copy(); self.assertEqual(root.clipboard_get(),plain); a.test(); self.assertIn('4 из 4',a.status.get())
            with patch('app.messagebox.showerror') as error:
                a.key.set(''); a.text_op(False); error.assert_called_once(); self.assertEqual(a.result.get('1.0','end-1c'),'')
            a.key.set(k)
            with tempfile.TemporaryDirectory() as t:
                x,y,z=[str(Path(t)/n) for n in ('in','enc','new')]; Path(x).write_bytes('Привет'.encode('cp1251'))
                with patch('app.filedialog.askopenfilename',return_value=x),patch('tkinter.simpledialog.askstring',return_value='cp1251'):
                    a.import_text(); self.assertEqual(a.source.get('1.0','end-1c'),'Привет')
                a.path.set(x);a.dest.set(y);a.file_op(False)
                deadline=time.monotonic()+5
                def poll():
                    if a.status.get()!='Обработка файла…' or time.monotonic()>=deadline: root.quit()
                    else: root.after(20,poll)
                root.after(20,poll); root.mainloop()
                self.assertEqual(a.status.get(),'Файл сохранён'); self.assertTrue(Path(y).exists())
                a.path.set(y);a.dest.set(z)
                with patch('tkinter.simpledialog.askstring',return_value='AB'*16): a.rotate()
                self.assertEqual(decrypt_bytes(Path(z).read_bytes(),bytes.fromhex('AB'*16)),Path(x).read_bytes())
                with patch('keys.load',return_value=parse_key(k)): a.autokey();self.assertEqual(a.key.get().lower(),k.lower())
            a.key_window(); root.update()
            win=[w for w in root.winfo_children() if isinstance(w,tk.Toplevel)][0]
            buttons=[w for w in win.winfo_children() if w.winfo_class()=='TButton']
            with patch('keys.save',return_value='12345678'),patch('keys.load',return_value=parse_key(k)),patch('keys.remove'),patch('app.messagebox.askyesno',return_value=True):
                for b in buttons:b.invoke()
            self.assertEqual(a.key.get(),'')
        finally: root.destroy()
