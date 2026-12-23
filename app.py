# BFCrypt 1.0 — Миньковская К. М.
"""Графический интерфейс BFCrypt (tkinter)."""
import logging
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from threading import Thread
from core import encrypt_bytes, decrypt_bytes, parse_key, trace, transform_file, key_id, read_header
from blowfish import selftest
import keys

BG = '#101b2c'; PANEL = '#19283e'; INK = '#f1f5f9'; MUTED = '#9bafc7'; ACCENT = '#80e0ce'
logging.basicConfig(filename=str(Path.home()/'.bfcrypt.log'), level=logging.INFO, format='%(asctime)s %(message)s')


class App:
    def __init__(self, root):
        self.root = root
        root.title('BFCrypt — симметричное шифрование')
        root.geometry('1050x760'); root.minsize(890, 680); root.configure(bg=BG)
        style = ttk.Style(); style.theme_use('clam')
        style.configure('TNotebook', background=BG, borderwidth=0)
        style.configure('TNotebook.Tab', padding=(18, 8), font=('Arial', 11))
        style.configure('TButton', padding=7, font=('Arial', 10))
        self.key = tk.StringVar(); self.bits = tk.StringVar(value='128'); self.kid = tk.StringVar()
        self.status = tk.StringVar(value='Готово к работе'); self.show = tk.BooleanVar()
        self.label(root, 'BFCrypt  /  01', 27, ACCENT).pack(anchor='w', padx=26, pady=(18, 0))
        self.label(root, 'Blowfish · CBC · контроль целостности', 13, MUTED).pack(anchor='w', padx=26)
        box = tk.Frame(root, bg=PANEL, padx=14, pady=10); box.pack(fill='x', padx=26, pady=12)
        self.label(box, 'Секретный ключ (HEX)', 11).grid(row=0, column=0, sticky='w', columnspan=3)
        self.entry = ttk.Entry(box, textvariable=self.key, show='•'); self.entry.grid(row=1,column=0,sticky='ew',padx=(0,8))
        ttk.Checkbutton(box,text='Показать',variable=self.show,command=lambda:self.entry.configure(show='' if self.show.get() else '•')).grid(row=1,column=1)
        ttk.Combobox(box,textvariable=self.bits,values=[str(i) for i in range(32,449,8)],width=6,state='readonly').grid(row=1,column=2,padx=6)
        ttk.Button(box,text='Генерировать ключ',command=self.gen).grid(row=1,column=3)
        ttk.Button(box,text='Управление ключами',command=self.key_window).grid(row=1,column=4,padx=5)
        box.columnconfigure(0,weight=1)
        nb=ttk.Notebook(root); nb.pack(fill='both',expand=True,padx=26)
        t=tk.Frame(nb,bg=PANEL,padx=12,pady=12); f=tk.Frame(nb,bg=PANEL,padx=12,pady=12); nb.add(t,text='Текст'); nb.add(f,text='Файлы')
        for col,title in [(0,'Исходное сообщение / HEX'),(1,'Результат операции')]:
            self.label(t,title,12).grid(row=0,column=col,sticky='w',padx=4); t.columnconfigure(col,weight=1)
        self.source=tk.Text(t,height=8,wrap='word',font=('Arial',12),bg='#edf2f7',fg=BG); self.result=tk.Text(t,height=8,wrap='word',font=('Arial',12),bg='#edf2f7',fg=BG)
        self.source.grid(row=1,column=0,sticky='nsew',padx=4,pady=6); self.result.grid(row=1,column=1,sticky='nsew',padx=4,pady=6); t.rowconfigure(1,weight=1)
        row=tk.Frame(t,bg=PANEL); row.grid(row=2,column=0,columnspan=2,sticky='ew')
        for text,cmd in [('Зашифровать',lambda:self.text_op(False)),('Расшифровать',lambda:self.text_op(True)),('Результат → ввод',self.transfer),('Копировать',self.copy),('Пример',self.example),('Импорт TXT',self.import_text)]: ttk.Button(row,text=text,command=cmd).pack(side='left',padx=3)
        self.details=tk.Text(t,height=6,wrap='word',font=('Arial',10),bg=BG,fg=ACCENT); self.details.grid(row=3,column=0,columnspan=2,sticky='ew',pady=(10,0))
        self.path=tk.StringVar(); self.dest=tk.StringVar()
        for i,(label,var) in enumerate([('Исходный файл',self.path),('Выходной файл',self.dest)]):
            self.label(f,label,12).grid(row=i*2,column=0,sticky='w'); ttk.Entry(f,textvariable=var).grid(row=i*2+1,column=0,sticky='ew',pady=8)
            ttk.Button(f,text='Выбрать',command=lambda v=var,i=i:v.set((filedialog.askopenfilename() if i==0 else filedialog.asksaveasfilename()) or v.get())).grid(row=i*2+1,column=1)
        f.columnconfigure(0,weight=1)
        self.file_buttons=[]
        for i,(s,dec) in enumerate([('Зашифровать файл',False),('Расшифровать файл',True)]):
            b=ttk.Button(f,text=s,command=lambda d=dec:self.file_op(d)); b.grid(row=4,column=i,sticky='w',pady=12); self.file_buttons.append(b)
        ttk.Button(f,text='Перешифровать на новом ключе',command=self.rotate).grid(row=5,column=0,sticky='w')
        ttk.Button(f,text='Импорт ключа по ID файла',command=self.autokey).grid(row=6,column=0,sticky='w',pady=8)
        self.label(f,'Файлы обрабатываются поблочно. Исходный файл не изменяется.',10,MUTED).grid(row=7,column=0,sticky='w')
        bottom=tk.Frame(root,bg=BG); bottom.pack(fill='x',padx=26,pady=10)
        tk.Label(bottom,textvariable=self.status,bg=BG,fg=ACCENT,font=('Arial',11)).pack(side='left')
        ttk.Button(bottom,text='Самотестирование',command=self.test).pack(side='right')
        self.label(root,'Учебный продукт. Не является сертифицированным СКЗИ.',10,MUTED).pack(anchor='w',padx=26,pady=(0,10))

    def label(self,parent,text,size,color=INK):
        return tk.Label(parent,text=text,font=('Arial',size),bg=parent.cget('bg'),fg=color)

    def safe(self,fn):
        try: return fn()
        except Exception as e:
            self.status.set('Ошибка: операция отклонена'); messagebox.showerror('BFCrypt',str(e)); logging.info('operation=failed type=%s',type(e).__name__)

    def gen(self):
        self.safe(lambda:self.key.set(keys.generate(int(self.bits.get())).hex().upper()))
        self.status.set('Ключ сгенерирован')

    def example(self):
        self.source.delete('1.0','end'); self.source.insert('1.0','Финансовый отчёт: выручка 125000 руб.\nФилиал: Владивосток.')

    def import_text(self):
        from tkinter.simpledialog import askstring
        def run():
            path=filedialog.askopenfilename()
            if not path: return
            enc=askstring('Кодировка','utf-8 / cp1251 / cp866',initialvalue='utf-8')
            if enc is None: return
            if enc.lower() not in ('utf-8','cp1251','cp866'): raise ValueError('Выберите указанную кодировку.')
            v=Path(path).read_bytes().decode(enc)
            self.source.delete('1.0','end'); self.source.insert('1.0',v)
        self.safe(run)

    def transfer(self):
        v=self.result.get('1.0','end-1c'); self.source.delete('1.0','end'); self.source.insert('1.0',v)

    def copy(self):
        self.root.clipboard_clear(); self.root.clipboard_append(self.result.get('1.0','end-1c')); self.status.set('Результат скопирован')

    def text_op(self,dec):
        self.result.delete('1.0','end'); self.details.delete('1.0','end')
        def run():
            k=parse_key(self.key.get()); v=self.source.get('1.0','end-1c')
            if not v: raise ValueError('Введите сообщение или HEX-контейнер.')
            raw=decrypt_bytes(bytes.fromhex(v),k) if dec else v.encode('utf-8')
            out=raw.decode('utf-8') if dec else encrypt_bytes(raw,k).hex().upper()
            self.result.insert('1.0',out); self.details.insert('1.0',trace(raw)); self.status.set('Успешно: '+('расшифровано' if dec else 'зашифровано'))
            logging.info('operation=%s key_id=%08x result=ok','decrypt' if dec else 'encrypt',key_id(k))
        self.safe(run)

    def file_op(self,dec):
        def run():
            k=parse_key(self.key.get()); a,b=self.path.get(),self.dest.get()
            if not a or not b: raise ValueError('Выберите оба файла.')
            for btn in self.file_buttons: btn.configure(state='disabled')
            self.status.set('Обработка файла…')
            def worker():
                try:
                    transform_file(a,b,k,dec); msg='Файл сохранён'; logging.info('file operation=%s key_id=%08x result=ok',dec,key_id(k))
                except Exception as e: msg='Ошибка: '+str(e); logging.info('file result=failed type=%s',type(e).__name__)
                self.root.after(0,lambda:self.done(msg))
            Thread(target=worker,daemon=True).start()
        self.safe(run)

    def done(self,msg):
        self.status.set(msg)
        for b in self.file_buttons: b.configure(state='normal')

    def autokey(self):
        def run():
            p=Path(self.path.get())
            with p.open('rb') as f: kid=read_header(f,p.stat().st_size)[1]
            self.key.set(keys.load(f'{kid:08x}').hex().upper()); self.status.set('Ключ найден в хранилище')
        self.safe(run)

    def rotate(self):
        from tkinter.simpledialog import askstring
        from cli import rotate_file
        def run():
            old=parse_key(self.key.get()); value=askstring('Ротация','Новый ключ HEX',show='•')
            if value is None: return
            new=parse_key(value); rotate_file(self.path.get(),self.dest.get(),old,new); self.status.set('Файл перешифрован')
        self.safe(run)

    def key_window(self):
        win=tk.Toplevel(self.root); win.title('Управление ключами'); win.geometry('420x180')
        ttk.Label(win,text='Идентификатор ключа (8 символов HEX)').pack(pady=5); ttk.Entry(win,textvariable=self.kid).pack(fill='x',padx=15)
        def store(): self.kid.set(keys.save(parse_key(self.key.get()))); self.status.set('Ключ сохранён в хранилище ОС')
        def load(): self.key.set(keys.load(self.kid.get()).hex().upper()); self.status.set('Ключ загружен')
        def remove():
            if messagebox.askyesno('Удаление','Удалить ключ из хранилища?'): keys.remove(self.kid.get()); self.key.set(''); self.status.set('Ключ удалён'); logging.info('key deletion result=ok')
        for label,fn in [('Сохранить текущий',store),('Загрузить',load),('Удалить',remove)]: ttk.Button(win,text=label,command=lambda f=fn:self.safe(f)).pack(pady=3)

    def test(self): self.safe(lambda:self.status.set(f'Самотестирование: {selftest()} из 4 векторов совпали'))


if __name__=='__main__':
    root=tk.Tk(); App(root); root.mainloop()
