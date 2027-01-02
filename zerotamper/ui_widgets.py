"""Reusable ZeroTamper visual components."""

from PySide6.QtCore import Qt, QPointF
from PySide6.QtGui import (
    QColor, QPainter, QPainterPath, QPen,
    QLinearGradient, QRadialGradient,
    QPolygonF, QBrush,
)
from PySide6.QtWidgets import (
    QLabel, QFrame, QVBoxLayout,
    QPushButton, QWidget, QCheckBox, QStyle, QStyleOptionButton,
)


STYLE = """
QWidget { background: #07131b; color: #e9f4f5; font-size: 13px; }
QLabel { background: transparent; }
QFrame#sidebar { background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #081923,stop:1 #061019); border-right: 1px solid #23424c; }
QFrame#panel { background: #0c202a; border: 1px solid #294a57; border-radius: 15px; }
QFrame#hero { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #092c34,stop:.55 #0a242d,stop:1 #0d413c); border: 1px solid #26756d; border-radius: 18px; }
QLabel#brand { font-size: 25px; font-weight: 800; color: #efffff; }
QLabel#eyebrow { font-size: 11px; font-weight: 800; color: #4fe6d0; }
QLabel#muted { color: #9db8c5; font-size: 12px; }
QLabel#heading { font-size: 29px; font-weight: 800; color: #f3ffff; }
QLabel#section { font-size: 18px; font-weight: 750; }
QLabel#badge { background: #112b36; border: 1px solid #325462; border-radius: 12px; padding: 7px 11px; color: #9fe9df; font-size: 11px; }
QPushButton { background: #142b36; border: 1px solid #365663; border-radius: 9px; padding: 9px 13px; font-weight: 600; }
QPushButton:hover { background: #1c4249; border-color: #45d7c1; }
QPushButton:pressed { background: #10252e; }
QPushButton:disabled { color: #65808d; background: #12232d; border-color: #253c47; }
QPushButton#nav { text-align: left; padding: 9px 12px; background: transparent; border: 1px solid transparent; color: #adc6d1; }
QPushButton#nav:hover { background: #15333d; color: #edffff; }
QPushButton#nav:checked { background: #0c3d38; border: 1px solid #117d6d; color: #67f8df; }
QPushButton#primary { background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #75ffe4,stop:.45 #27e9be,stop:1 #0ac990); color: #04251e; border: 1px solid #79ffe1; border-radius: 19px; font-size: 19px; font-weight: 800; padding: 14px 25px; }
QPushButton#primary:hover { background: #8affdf; }
QPushButton#primary:disabled { background: #244c48; color: #b5cfca; border-color: #34605a; }
QCheckBox { color: #c4d9dd; background: transparent; spacing: 8px; }
QCheckBox::indicator {
    width: 16px; height: 16px; border: 2px solid #91b8c5;
    border-radius: 4px; background: #07131b;
}
QCheckBox::indicator:checked { background: #45e5be; border-color: #45e5be; }
QCheckBox::indicator:hover, QCheckBox::indicator:focus { border-color: #f3ffff; }
QPushButton#scanMode { background:#0c2530; border:1px solid #315562; border-radius:10px; padding:10px; color:#c2d8df; }
QPushButton#scanMode:checked { background:#0e4039; color:#76ffe0; border:1px solid #35d9b8; }
QPushButton#scanMode:hover { border-color:#69e1cf; }
QPushButton#scanMode:disabled { color:#72919e; }
QPushButton#scanMode:checked:disabled { color:#73b8ac; border-color:#28766b; }
QWidget#modeTile { background:transparent; }
QLabel#scanScope { color:#a9d0d6; font-size:12px; }
QLabel#resultTitle { font-size:15px; font-weight:700; color:#e9f4f5; }
QPushButton#cancelScan { background:#30212c; border:1px solid #b75e72; color:#ff9eb0; }
QPushButton#cancelScan:disabled { color:#947783; }
QTreeWidget { background: #0b2029; alternate-background-color: #102833; border: 1px solid #24434f; border-radius: 8px; outline: 0; }
QTreeWidget::item { padding: 8px 5px; border-bottom: 1px solid #203c47; }
QTreeWidget::item:selected { background: #17483f; color: #ffffff; }
QHeaderView::section { background: #17323e; color: #b7d2df; border: none; padding: 9px 8px; font-size: 12px; font-weight: 700; }
QLineEdit { background: #081a23; border: 1px solid #2e5660; border-radius: 10px; padding: 10px; }
QLineEdit:focus { border-color: #45d7c1; }
QFrame#segwrap { background:#0a1c25; border:1px solid #294a57; border-radius:12px; }
QPushButton#seg { background: transparent; border: 1px solid transparent; border-radius: 10px; padding: 10px 14px; color: #a9c3cf; font-weight: 700; }
QPushButton#seg:hover { background: #12313c; color: #edffff; border-color: #244b57; }
QPushButton#seg:checked { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #17483f, stop:1 #0c3d38); border: 1px solid #1cc5a8; color: #72f7df; }
QScrollArea { border:0; background:#07131b; }
QPlainTextEdit { background: #081a23; border: 1px solid #244651; border-radius: 10px; padding: 10px; selection-background-color: #23665b; }
QProgressBar { border: none; background: #25454c; border-radius: 3px; height: 6px; max-height: 6px; }
QProgressBar::chunk { background: #39efc1; border-radius: 3px; }
QSplitter::handle { background: #07131b; width: 9px; }
QToolTip { color: #e7edf5; background: #203d48; border: 1px solid #41636d; padding: 6px; }
QScrollBar:vertical { background: #0a1b24; width: 9px; margin: 2px; }
QScrollBar::handle:vertical { background: #345665; border-radius: 4px; min-height: 20px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
"""


class SettingsCheckBox(QCheckBox):
    """Keep Qt input and accessibility, with a tick on the styled indicator."""

    def paintEvent(self, event):
        super().paintEvent(event)
        if not self.isChecked():
            return
        option = QStyleOptionButton()
        self.initStyleOption(option)
        rect = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, option, self)
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.translate(rect.x(), rect.y())
            painter.scale(rect.width() / 20, rect.height() / 20)
            painter.setPen(QPen(QColor('#04251e'), 2.4, Qt.PenStyle.SolidLine,
                                Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.drawPolyline(QPolygonF([QPointF(5, 10), QPointF(9, 14), QPointF(15, 6)]))


def label(text, name=''):
    w = QLabel(text)
    w.setTextFormat(Qt.TextFormat.PlainText)
    if name: w.setObjectName(name)
    return w


def panel(name='panel'):
    w = QFrame(); w.setObjectName(name)
    l = QVBoxLayout(w); l.setContentsMargins(16, 14, 16, 14); l.setSpacing(8)
    return w, l


class MetricCard(QPushButton):
    """A keyboard-accessible status card whose layout determines its size."""
    def sizeHint(self):
        return self.layout().sizeHint() if self.layout() else super().sizeHint()
    def minimumSizeHint(self):
        return self.layout().minimumSize() if self.layout() else super().minimumSizeHint()


class Shield(QWidget):
    """Decorative status icon, not a security assertion."""
    def __init__(self, size=72):
        super().__init__(); self.setFixedSize(size, size); self.state = 'ready'
    def set_state(self, state):
        self.state = state; self.update()
    def paintEvent(self, event):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(self.width()/80, self.height()/80)
        c = QColor({'ready':'#7dced0','running':'#7dced0','clear':'#61dfc4',
                    'review':'#f7c66c','detected':'#fb8495','failed':'#fb8495'}.get(self.state,'#a6b7c8'))
        glow = QRadialGradient(QPointF(40,42),40)
        halo = QColor(c); halo.setAlpha(55); transparent = QColor(c); transparent.setAlpha(0)
        glow.setColorAt(0,halo); glow.setColorAt(1,transparent)
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(QBrush(glow)); p.drawEllipse(0,0,80,80)
        path = QPainterPath(QPointF(40, 8)); path.lineTo(67, 19); path.lineTo(67,40)
        path.cubicTo(67,54,55,66,40,73); path.cubicTo(25,66,13,54,13,40)
        path.lineTo(13,19); path.closeSubpath()
        grad = QLinearGradient(13,10,67,73)
        a=QColor(c); a.setAlpha(70); b=QColor('#09232c'); b.setAlpha(230)
        grad.setColorAt(0,a); grad.setColorAt(0.55,b); grad.setColorAt(1,a)
        p.setBrush(QBrush(grad))
        for width, alpha in [(8,12),(5,35),(2.4,255)]:
            edge=QColor(c); edge.setAlpha(alpha); pen=QPen(edge,width); pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin); p.setPen(pen); p.drawPath(path)
        p.setBrush(Qt.BrushStyle.NoBrush)
        pen=QPen(c,2.7); pen.setCapStyle(Qt.PenCapStyle.RoundCap); pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin); p.setPen(pen)
        if self.state == 'clear':
            p.drawLine(QPointF(28,40),QPointF(37,49)); p.drawLine(QPointF(37,49),QPointF(53,31))
        elif self.state in ('review','detected','failed'):
            p.drawLine(QPointF(40,28),QPointF(40,43)); p.drawPoint(QPointF(40,51))
        else:
            p.drawRect(25,28,30,19); p.drawLine(QPointF(22,52),QPointF(58,52)); p.drawLine(QPointF(25,47),QPointF(22,52)); p.drawLine(QPointF(55,47),QPointF(58,52))
        p.end()


class Landscape(QWidget):
    def __init__(self):
        super().__init__(); self.setMinimumHeight(50); self.setMaximumHeight(150)
    def paintEvent(self, event):
        p=QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing); p.scale(self.width()/180,self.height()/150)
        glow=QRadialGradient(QPointF(100,90),90); glow.setColorAt(0,QColor('#12584f')); glow.setColorAt(1,QColor('#081923'))
        p.fillRect(0,0,180,150,QBrush(glow)); p.setPen(Qt.PenStyle.NoPen)
        for color, points in [('#12424b',[(0,115),(40,70),(63,90),(116,34),(180,101),(180,150),(0,150)]),('#1c837b',[(30,124),(116,34),(97,83),(120,73),(136,98),(180,125),(180,150),(0,150)]),('#0b3039',[(0,113),(35,91),(77,116),(125,83),(180,117),(180,150),(0,150)]),('#071c25',[(0,129),(55,108),(99,132),(149,104),(180,119),(180,150),(0,150)])]:
            p.setBrush(QColor(color)); p.drawPolygon(QPolygonF([QPointF(x,y) for x,y in points]))
        for x,y,h in [(8,131,45),(23,143,27),(46,141,23),(146,145,35),(169,140,49),(157,150,25)]:
            p.setBrush(QColor('#06151d')); p.drawRect(int(x-1),int(y-h/3),3,int(h/3));
            for j in range(3):
                top=y-h+j*h*.18; half=h*(.15+j*.035); p.drawPolygon(QPolygonF([QPointF(x,top),QPointF(x-half,top+h*.48),QPointF(x+half,top+h*.48)]))
        p.end()
