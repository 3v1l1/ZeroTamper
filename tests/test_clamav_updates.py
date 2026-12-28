import subprocess
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from zerotamper import clamav_updates as u

OFF = u.State("freshclam.service","disabled","inactive")
ON = u.State("freshclam.service","enabled","active")


def result(state=None,code=0):
    if state is None:
        data="LoadState=not-found\n"
    else:
        data=f"Id={state.unit}\nUnitFileState={state.enabled}\nActiveState={state.active}\nLoadState=loaded\n"
    return SimpleNamespace(returncode=code,stdout=data.encode())


class Updates(unittest.TestCase):
    def setUp(self):
        self.run=self.enterContext(patch.object(u,"trusted_run"))
        self.enterContext(patch.object(u,"signatures",return_value="Stale"))

    def test_read_only(self):
        self.run.side_effect=[result(OFF),result(),result(),result()]
        self.assertEqual(u.check(),(OFF,"Stale",""))
        for call in self.run.call_args_list:
            self.assertEqual(call.args[0][3],"show")

    def test_no_unit(self):
        self.run.return_value=result()
        self.assertFalse(u.check()[0].controls)

    def test_alt_service(self):
        alt=u.State(u.UNITS[1],"enabled","active")
        self.run.side_effect=[result(),result(alt),result(),result()]
        self.assertEqual(u.inspect(),alt)

    def test_timer_precedence(self):
        timer=u.State(u.UNITS[2],"enabled","active")
        self.run.side_effect=[result(),result(OFF),result(timer),result()]
        self.assertEqual(u.inspect(),timer)

    def test_overlap(self):
        self.run.side_effect=[result(ON),result(u.State(u.UNITS[1],"enabled","active")),result(),result()]
        self.assertFalse(u.inspect().controls)

    def test_unknown_alias(self):
        self.run.return_value=result(u.State("other.service","enabled","active"))
        self.assertFalse(u.inspect().controls)

    def test_bad_action(self):
        with patch.object(u,"inspect",return_value=OFF):
            u.check("restart",OFF)
        self.run.assert_not_called()

    def test_masked(self):
        self.assertFalse(u.State(ON.unit,"masked","inactive").allows("enable"))

    def test_stale_state(self):
        with patch.object(u,"inspect",return_value=ON):
            u.check("enable",OFF)
        self.run.assert_not_called()

    def test_failed(self):
        state=u.State(ON.unit,"enabled","failed")
        self.assertTrue(state.allows("enable"))
        self.assertTrue(state.allows("disable"))

    def test_untrusted(self):
        self.run.side_effect=RuntimeError("private")
        state,_,_=u.check()
        self.assertFalse(state.controls)
        self.assertNotIn("private",state.describe())

    def test_timeout(self):
        self.run.side_effect=subprocess.TimeoutExpired("tool",1)
        self.assertIn("timed out",u.check()[0].note)

    def change(self,action,old,new,code=0):
        with patch.object(u,"inspect",side_effect=[old,new]):
            self.run.return_value=result(code=code)
            answer=u.check(action,old)
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0],["systemctl","--system","--no-pager",action,"--now","freshclam.service"])
        return answer

    def test_enable(self):
        state,fresh,note=self.change("enable",OFF,ON)
        self.assertEqual(state,ON)
        self.assertIn("enabled",note)
        self.assertEqual(fresh,"Stale")

    def test_disable(self):
        self.assertIn("disabled",self.change("disable",ON,OFF)[2])

    def test_unverified(self):
        self.assertIn("not confirmed",self.change("enable",OFF,OFF)[2])

    def test_auth_cancel(self):
        self.assertIn("cancelled",self.change("enable",OFF,OFF,1)[2])

    def test_no_repeat(self):
        self.assertFalse(ON.allows("enable"))
        self.assertFalse(OFF.allows("disable"))


class OpenSUSETimer(unittest.TestCase):
    timer = u.State("freshclam.timer", "disabled", "inactive")
    active = u.State("freshclam.timer", "enabled", "active")

    def inspect(self, timer, worker="inactive"):
        static = u.State("freshclam.service","static",worker)
        with patch.object(u,"trusted_run",side_effect=[result(static),result(),result(),result(timer)]) as run:
            current = u.inspect()
            self.assertEqual(run.call_args.args[0][-1],"freshclam.timer")
            return current

    def test_enable_button(self):
        self.assertTrue(self.inspect(self.timer).allows("enable"))

    def test_enabled(self):
        current = self.inspect(self.active)
        self.assertTrue(current.allows("disable"))
        self.assertFalse(current.allows("enable"))

    def test_worker_running(self):
        self.assertEqual(self.inspect(self.active,"activating"),self.active)

    def test_worker_failed(self):
        self.assertEqual(self.inspect(self.active,"failed"),self.active)

    def test_static_only(self):
        current = self.inspect(None)
        self.assertFalse(current.controls)
        self.assertIn("scheduler",current.describe())

    def test_masked_timer(self):
        current = self.inspect(u.State("freshclam.timer","masked","inactive"))
        self.assertFalse(current.controls)
        self.assertIn("masked",current.describe())

    def test_timer_actions(self):
        for action,old,new in (("enable",self.timer,self.active),("disable",self.active,self.timer)):
            with patch.object(u,"inspect",side_effect=[old,new]), patch.object(u,"signatures",return_value="Aging"), \
                 patch.object(u,"trusted_run",return_value=result()) as run:
                state,level,note = u.check(action,old)
                self.assertEqual(state,new)
                self.assertEqual(level,"Aging")
                self.assertEqual(run.call_args.args[0],["systemctl","--system","--no-pager",action,"--now","freshclam.timer"])

    def test_signature_labels(self):
        import sys
        for level in ("fresh","aging","stale","unverified"):
            stub=SimpleNamespace(probe_database_freshness=lambda path:(level,""))
            with patch.dict(sys.modules,{"zerotamper.clamav_freshness":stub}), \
                 patch.object(u,"find_executable",return_value="/usr/bin/clamscan"):
                self.assertEqual(u.signatures(),level.capitalize())


class QtControls(unittest.TestCase):
    def test_offscreen(self):
        try:
            from PySide6.QtWidgets import QApplication,QWidget,QVBoxLayout,QPushButton,QLabel,QMessageBox
            from PySide6.QtTest import QTest
        except ImportError:
            self.skipTest("Qt test runtime unavailable")
        app=QApplication.instance() or QApplication([])
        owner=QWidget()
        self.addCleanup(owner.deleteLater)
        refresh=u.build_controls(owner,QVBoxLayout(owner))
        button=owner.findChild(QPushButton,"enableFreshClam")
        disable=owner.findChild(QPushButton,"disableFreshClam")
        label=owner.findChild(QLabel,"freshclamStatus")
        def wait_for(condition):
            for _ in range(100):
                if condition():
                    return
                QTest.qWait(20)
            self.fail("Updater UI timed out")
        off, on = OpenSUSETimer.timer, OpenSUSETimer.active
        with patch.object(u,"check",side_effect=[(off,"Stale",""),(on,"Fresh",""),(off,"Fresh","")]) as check, \
             patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.No) as ask:
            refresh()
            wait_for(button.isEnabled)
            self.assertIn("Stale",label.text())
            button.click()
            self.assertEqual(check.call_count,1)
            self.assertEqual(ask.call_args.args[-1],QMessageBox.StandardButton.No)
            ask.return_value=QMessageBox.StandardButton.Yes
            button.click()
            wait_for(disable.isEnabled)
            self.assertFalse(button.isEnabled())
            check.assert_called_with("enable",off)
            disable.click()
            wait_for(button.isEnabled)
            check.assert_called_with("disable",on)
            self.assertFalse(owner.updater_busy)
