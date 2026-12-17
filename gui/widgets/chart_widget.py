import matplotlib
matplotlib.use('QtAgg')
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from PyQt6.QtWidgets import QWidget, QVBoxLayout

class RealtimeLineChartWidget(QWidget):
    """Embeddable real-time multi-line Matplotlib chart canvas for bandwidth & anomalies."""
    def __init__(self, title="Network Bandwidth & Anomaly Score", parent=None):
        super().__init__(parent)

        self.figure = Figure(figsize=(7, 3), dpi=90, facecolor='#111827')
        self.canvas = FigureCanvas(self.figure)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.canvas)

        self.ax1 = self.figure.add_subplot(111)
        self.ax2 = self.ax1.twinx()
        self.title = title
        self._init_chart()

    def _init_chart(self):
        self.ax1.set_facecolor('#0f172a')
        self.figure.subplots_adjust(top=0.88, bottom=0.18, left=0.10, right=0.90)
        
        self.ax1.tick_params(colors='#94a3b8', labelsize=9)
        self.ax2.tick_params(colors='#ef4444', labelsize=9)
        
        for spine in self.ax1.spines.values():
            spine.set_color('#1e293b')
        for spine in self.ax2.spines.values():
            spine.set_color('#1e293b')

        self.ax1.set_ylabel('Packets / sec (PPS)', color='#38bdf8', fontsize=10, fontweight='bold')
        self.ax2.set_ylabel('Anomaly Threat Index', color='#ef4444', fontsize=10, fontweight='bold')
        self.ax1.grid(True, color='#1e293b', linestyle='--', alpha=0.6)

    def update_chart(self, timestamps, pps_list, anomaly_scores):
        self.ax1.clear()
        self.ax2.clear()
        self._init_chart()

        if not timestamps:
            self.canvas.draw()
            return

        x = range(len(timestamps))
        
        # Plot PPS area chart
        self.ax1.plot(x, pps_list, color='#38bdf8', linewidth=2.0, label='PPS')
        self.ax1.fill_between(x, pps_list, color='#0284c7', alpha=0.2)

        # Plot Anomaly score line
        self.ax2.plot(x, anomaly_scores, color='#ef4444', linestyle='-', linewidth=2.0, label='Threat Index')
        self.ax2.set_ylim(-0.05, 1.05)

        # X-axis label formatting
        if len(timestamps) > 8:
            step = max(1, len(timestamps) // 6)
            ticks = list(range(0, len(timestamps), step))
            labels = [timestamps[i] for i in ticks]
            self.ax1.set_xticks(ticks)
            self.ax1.set_xticklabels(labels, rotation=15, ha='right', color='#94a3b8', fontsize=8)

        self.canvas.draw()


class PieChartWidget(QWidget):
    """Embeddable protocol breakdown pie chart canvas."""
    def __init__(self, title="Protocol Distribution", parent=None):
        super().__init__(parent)
        self.figure = Figure(figsize=(3.5, 3), dpi=90, facecolor='#111827')
        self.canvas = FigureCanvas(self.figure)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.canvas)
        self.ax = self.figure.add_subplot(111)

    def update_pie(self, protocol_counts):
        self.ax.clear()
        self.ax.set_facecolor('#111827')

        labels = []
        sizes = []
        colors = ['#38bdf8', '#a855f7', '#34d399', '#f43f5e']

        for k, v in protocol_counts.items():
            if v > 0:
                labels.append(k)
                sizes.append(v)

        if not sizes or sum(sizes) == 0:
            labels = ['No Data']
            sizes = [1]
            colors = ['#334155']

        self.ax.pie(
            sizes,
            labels=labels,
            autopct='%1.1f%%',
            startangle=140,
            colors=colors[:len(sizes)],
            textprops={'color': '#f8fafc', 'fontsize': 9, 'weight': 'bold'},
            wedgeprops={'edgecolor': '#111827', 'linewidth': 1.5}
        )
        self.figure.subplots_adjust(top=0.95, bottom=0.05, left=0.05, right=0.95)
        self.canvas.draw()
