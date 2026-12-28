"""Qt dashboard widgets using the existing PySide6 dependency."""
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QPainter, QPen, QColor, QFont
from PySide6.QtWidgets import (QWidget,QLabel,QFrame,QVBoxLayout,QHBoxLayout,QGridLayout,
    QScrollArea,QPushButton,QDialog,QPlainTextEdit,QApplication,QSizePolicy,QProgressBar)
from .dashboard_model import GROUPS, counts_for, finding_view, beginner_view


def text(value, color=None, bold=False):
    w=QLabel(str(value)); w.setTextFormat(Qt.TextFormat.PlainText); w.setWordWrap(True)
    w.setStyleSheet('background:transparent;'+(f'color:{color};' if color else '')+('font-weight:700;' if bold else ''))
    w.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return w

class Donut(QWidget):
    def __init__(self):
        super().__init__(); self.setFixedSize(108,108); self.counts=None
    def set_counts(self,counts): self.counts=counts; self.update()
    def paintEvent(self,event):
        p=QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect=QRectF(12,12,self.width()-24,self.height()-24)
        p.setPen(QPen(QColor('#29454f'),13)); p.drawEllipse(rect)
        total=sum(self.counts.values()) if self.counts is not None else 0
        start=90*16; done=0
        if total:
            for key,_,color in GROUPS:
                before=round(done*5760/total); done+=self.counts[key]; span=round(done*5760/total)-before
                if span: p.setPen(QPen(QColor(color),13)); p.drawArc(rect,start-before,-span)
        p.setPen(QColor('#edfafa')); f=QFont(self.font()); f.setPointSize(19); f.setBold(True); p.setFont(f)
        p.drawText(QRectF(0,25,self.width(),36),Qt.AlignmentFlag.AlignCenter,str(total) if self.counts is not None else '—')
        f.setPointSize(9); f.setBold(False); p.setFont(f); p.drawText(QRectF(0,60,self.width(),20),Qt.AlignmentFlag.AlignCenter,'Checks')
        p.end()

class Overview(QFrame):
    def __init__(self):
        super().__init__(); self.setObjectName('panel'); l=QHBoxLayout(self); l.setContentsMargins(12,7,12,7); l.setSpacing(12)
        self.donut=Donut(); l.addWidget(self.donut)
        legend=QGridLayout(); legend.setVerticalSpacing(2); legend.setHorizontalSpacing(10); self.values={}
        legend.addWidget(text('Check status distribution',bold=True),0,0,1,2)
        for i,(key,title,color) in enumerate(GROUPS,1):
            legend.addWidget(text('●  '+title,color),i,0); self.values[key]=text('—'); legend.addWidget(self.values[key],i,1)
        l.addLayout(legend,2)
        coverage=QVBoxLayout(); coverage.setSpacing(4); coverage.addWidget(text('Check completion',bold=True)); self.coverage=text('No current results'); coverage.addWidget(self.coverage)
        self.bar=QProgressBar(); self.bar.setRange(0,100); self.bar.setTextVisible(False); coverage.addWidget(self.bar)
        coverage.addWidget(text('Reported checks, not a safety score.','#9db8c5')); l.addLayout(coverage,2)
        self.set_rows(None)
    def set_rows(self,rows):
        c=counts_for(rows or []); total=sum(c.values()); self.donut.set_counts(c if rows is not None else None)
        for k,v in self.values.items(): v.setText(f'{c[k]}  ({c[k]/total:.0%})' if total else '—')
        checked=total-c['unchecked']; self.bar.setValue(round(checked*100/total) if total else 0)
        self.coverage.setText(f'{checked} of {total} checks with results\n{c["unchecked"]} not checked' if total else 'No current results')

class FindingPanel(QWidget):
    def __init__(self):
        super().__init__(); self.raw=''; self.raw_full=''; self.current_name='Finding'; self.compact=False; self.technical=False; self.current_row=None; self.current_scope=''; l=QVBoxLayout(self); l.setContentsMargins(0,0,0,0); l.setSpacing(5)
        self.scroll=QScrollArea(); self.scroll.setWidgetResizable(True); self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body=QWidget(); self.body.setStyleSheet('background:transparent;'); self.layout=QVBoxLayout(self.body); self.layout.setContentsMargins(0,0,4,0); self.layout.setSpacing(7); self.scroll.setWidget(self.body); l.addWidget(self.scroll,1)
        self.open_button=QPushButton('View original evidence'); self.open_button.clicked.connect(self.open_evidence); self.mode_button=QPushButton('Technical view'); self.mode_button.setCheckable(True); self.mode_button.toggled.connect(self.change_mode); controls=QHBoxLayout(); controls.addWidget(self.mode_button); controls.addWidget(self.open_button,1); l.addLayout(controls); self.clear()
    def _reset(self):
        while self.layout.count():
            item=self.layout.takeAt(0); w=item.widget()
            if w: w.hide(); w.deleteLater()
        self.scroll.verticalScrollBar().setValue(0)
    def set_compact(self,compact):
        self.compact=compact; self.layout.setSpacing(4 if compact else 7)
        self.open_button.setStyleSheet('padding: 5px 8px;' if compact else '')
        for i in range(self.layout.count()):
            widget=self.layout.itemAt(i).widget()
            if widget is not None and widget.property('findingSection'):
                widget.layout().setContentsMargins(8,4,8,4) if compact else widget.layout().setContentsMargins(9,7,9,7)
                widget.layout().setSpacing(2 if compact else 4)

    def section(self,title,content):
        f=QFrame(); f.setStyleSheet('QFrame {background:#102a33;border:1px solid #254a54;border-radius:8px;} QLabel{border:0;}'); v=QVBoxLayout(f); f.setProperty('findingSection',True); v.setContentsMargins(8,4,8,4) if self.compact else v.setContentsMargins(9,7,9,7); v.setSpacing(2 if self.compact else 4)
        v.addWidget(text(title,'#70dfcf',True)); v.addWidget(text(content)); self.layout.addWidget(f)
    def clear(self): self.setPlainText('')
    def setPlainText(self,value):
        self._reset(); self.current_row=None; self.mode_button.setEnabled(False); self.raw=self.raw_full=value; self.current_name='Finding'; self.open_button.setEnabled(bool(value))
        self.section('Status',value or 'Select a security check to inspect its evidence.'); self.layout.addStretch()
    def change_mode(self,technical):
        self.technical=technical; self.mode_button.setText('Simple view' if technical else 'Technical view')
        if self.current_row is not None: self.show_finding(self.current_row,self.current_scope)
    def show_finding(self,row,scope):
        self.current_row=row; self.current_scope=scope; self.mode_button.setEnabled(True)
        self._reset(); self.current_name=row.get('name','Finding'); self.raw=str(row.get('detail','')); self.raw_full=self.raw; self.open_button.setEnabled(bool(self.raw_full))
        r=row.get('rootkit',{}); a=row.get('audit',{})
        if r.get('output'): self.raw_full+='\n\nSTORED ENGINE OUTPUT\n'+str(r['output'])
        if a:
            for k in ('warnings','suggestions'):
                self.raw_full+='\n\nALL STORED '+k.upper()+'\n'+'\n'.join(map(str,a.get(k,[])))
        m=finding_view(row,scope) if self.technical else beginner_view(row,scope)
        if self.technical: self.section('Summary',m['summary'])
        else:
            self.section('What happened?',m['summary']); self.section('Should I worry?',m['verdict']); self.section('What should I do next?',m['action'])
        if m['stats']:
            f=QFrame(); f.setStyleSheet('QFrame{background:#102a33;border:1px solid #254a54;border-radius:8px;} QLabel{border:0;}'); g=QGridLayout(f); g.setContentsMargins(8,7,8,7); g.setSpacing(6)
            for i,(k,v) in enumerate(m['stats']):
                cell=QWidget(); cl=QVBoxLayout(cell); cl.setContentsMargins(3,0,3,0); cl.setSpacing(2); cl.addWidget(text(k,'#9db8c5')); color='#ffce70' if k in ('Added','Removed','Changed','Warnings','Suggestions','Indicator lines') and str(v).isdigit() and int(v)>0 else '#ff789a' if k=='Infected files' and str(v).isdigit() and int(v)>0 else '#70dfcf'; value=text(v,color,True); cl.addWidget(value); g.addWidget(cell,i//2,i%2)
            self.layout.addWidget(f)
        if self.technical:
            self.section('Key evidence','\n'.join('• '+s for s in m['evidence'])); self.section('Why it matters',m['why']); self.section('Recommended next step',m['action'])
        else:
            if m['evidence']: self.section('Details from this check','\n'.join('• '+s for s in m['evidence']))
            self.section('What does this check do?',m['meaning'])
        self.layout.addStretch(); self.open_button.setEnabled(bool(self.raw_full)); self.scroll.verticalScrollBar().setValue(0)
    def open_evidence(self):
        d=QDialog(self); d.setWindowTitle('ZeroTamper | Evidence'); d.resize(850,620); l=QVBoxLayout(d); l.addWidget(text(self.current_name,bold=True)); l.addWidget(text('Stored evidence only. It may contain sensitive system details.','#9db8c5'))
        edit=QPlainTextEdit(); edit.setReadOnly(True); edit.setPlainText(self.raw_full); l.addWidget(edit,1); row=QHBoxLayout(); copy=QPushButton('Copy evidence'); copy.clicked.connect(lambda:QApplication.clipboard().setText(self.raw_full)); row.addWidget(copy); row.addStretch(); close=QPushButton('Close'); close.clicked.connect(d.accept); row.addWidget(close); l.addLayout(row); d.exec()

class ScanHistory(QFrame):
    """Actual completed base scans, session only; audits are not new scans."""
    def __init__(self):
        super().__init__(); self.setObjectName('panel'); self.history=[]
        l=QVBoxLayout(self); l.setContentsMargins(10,7,10,7); l.setSpacing(3)
        l.addWidget(text('Scan activity · this session',bold=True))
        self.plot=HistoryPlot(); l.addWidget(self.plot,1)
        self.note=text('No completed scans yet.','#9db8c5'); l.addWidget(self.note)
    def set_history(self,history):
        self.history=list(history[-7:]); self.plot.history=self.history; self.plot.update()
        self.note.setText('● Checks with results   /   Issues (review + detections)\nBase scans only; audits do not add points.' if self.history else 'No completed scans yet.')

class HistoryPlot(QWidget):
    def __init__(self):
        super().__init__(); self.history=[]; self.setMinimumHeight(78); self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Expanding)
    def paintEvent(self,event):
        p=QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w,h=self.width(),self.height(); left=27; bottom=h-18; top=8; width=max(1,w-left-6); height=max(1,bottom-top)
        if not self.history:
            p.setPen(QColor('#9db8c5')); p.drawText(self.rect(),Qt.AlignmentFlag.AlignCenter,'Run a scan to see activity'); p.end(); return
        peak=max(1,max(max(n,i) for _,n,i in self.history)); p.setPen(QColor('#9db8c5'))
        p.drawText(QRectF(0,0,left-3,18),Qt.AlignmentFlag.AlignRight,str(peak)); p.drawText(QRectF(0,bottom-8,left-3,17),Qt.AlignmentFlag.AlignRight,'0')
        p.setPen(QPen(QColor('#34535e'),1)); p.drawLine(left,bottom,w-6,bottom); p.drawLine(left,top,w-6,top)
        step=width/len(self.history); previous=None
        for idx,(mode,n,issues) in enumerate(self.history):
            x=left+step*(idx+.5); bw=min(24,step*.5); bh=height*n/peak
            p.fillRect(QRectF(x-bw/2,bottom-bh,bw,bh),QColor('#28bda4'))
            y=bottom-height*issues/peak
            p.setPen(QPen(QColor('#ffce70'),2))
            if previous is not None: p.drawLine(previous[0],previous[1],int(x),int(y))
            p.setBrush(QColor('#ffce70')); p.drawEllipse(QRectF(x-3,y-3,6,6)); previous=(int(x),int(y))
            p.setPen(QColor('#b7d2df')); p.drawText(QRectF(x-step/2,bottom,step,18),Qt.AlignmentFlag.AlignCenter,str(idx+1))
        p.end()
