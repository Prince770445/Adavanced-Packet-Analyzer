// SPDX-License-Identifier: MIT
#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QVBoxLayout>

#include "apa/core/file_util.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/dpi/signature_db.hpp"
#include "pages.hpp"
#include "theme.hpp"

namespace gui {

namespace {
QString joinCidr(const std::vector<apa::CidrRange>& v) { QStringList l; for (const auto& c : v) l << QString::fromStdString(c.toString()); return l.join(", "); }
QString joinPorts(const std::vector<apa::PortRange>& v) { QStringList l; for (const auto& p : v) l << QString::fromStdString(p.toString()); return l.join(", "); }
QString joinStr(const std::vector<std::string>& v) { QStringList l; for (const auto& s : v) l << QString::fromStdString(s); return l.join(", "); }
QString joinProto(const std::vector<apa::Protocol>& v) { QStringList l; for (auto p : v) l << apa::protocolName(p); return l.join(", "); }
QStringList splitList(const QString& s) { QStringList out; for (const QString& p : s.split(',', Qt::SkipEmptyParts)) { const QString t = p.trimmed(); if (!t.isEmpty()) out << t; } return out; }
}  // namespace

RulesPage::RulesPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel("Rule manager", this);
    title->setObjectName("pageTitle");
    layout->addWidget(title);
    auto* note = new QLabel("Rules decide which packets are retained in the filtered export and are counted as excluded in the statistics. "
                            "They never modify the original capture and never block live network traffic. Higher priority rules are evaluated first; the first match wins.", this);
    note->setObjectName("muted");
    note->setWordWrap(true);
    layout->addWidget(note);

    auto* bar = new QHBoxLayout();
    auto* add = new QPushButton("Add rule", this);
    add->setObjectName("primary");
    auto* edit = new QPushButton("Edit", this);
    auto* remove = new QPushButton("Remove", this);
    auto* toggle = new QPushButton("Enable / disable", this);
    auto* load = new QPushButton("Load JSON...", this);
    auto* save = new QPushButton("Save JSON...", this);
    auto* test = new QPushButton("Test rules on current capture", this);
    bar->addWidget(add); bar->addWidget(edit); bar->addWidget(remove); bar->addWidget(toggle);
    bar->addStretch();
    bar->addWidget(new QLabel("Default action:", this));
    default_action_ = new QComboBox(this);
    default_action_->addItems({"allow", "deny"});
    bar->addWidget(default_action_);
    bar->addWidget(load); bar->addWidget(save); bar->addWidget(test);
    layout->addLayout(bar);

    table_ = new QTableWidget(this);
    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels({"Enabled", "Priority", "Id", "Name", "Action", "Match conditions"});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->setVisible(false);
    table_->setAlternatingRowColors(true);
    layout->addWidget(table_, 2);

    summary_ = new QLabel(this);
    summary_->setObjectName("muted");
    layout->addWidget(summary_);
    stats_ = new QTableWidget(this);
    stats_->setColumnCount(4);
    stats_->setHorizontalHeaderLabels({"Rule", "Action", "Matched packets", "Matched bytes"});
    stats_->horizontalHeader()->setStretchLastSection(true);
    stats_->verticalHeader()->setVisible(false);
    stats_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(stats_, 1);

    connect(add, &QPushButton::clicked, this, &RulesPage::addRule);
    connect(edit, &QPushButton::clicked, this, &RulesPage::editRule);
    connect(table_, &QTableWidget::doubleClicked, this, &RulesPage::editRule);
    connect(remove, &QPushButton::clicked, this, &RulesPage::removeRule);
    connect(toggle, &QPushButton::clicked, this, &RulesPage::toggleRule);
    connect(load, &QPushButton::clicked, this, &RulesPage::loadRules);
    connect(save, &QPushButton::clicked, this, &RulesPage::saveRules);
    connect(test, &QPushButton::clicked, this, &RulesPage::testRules);
    connect(default_action_, &QComboBox::currentIndexChanged, this, [this](int i) {
        ctx_->rules().default_action = i == 1 ? apa::RuleAction::Deny : apa::RuleAction::Allow;
        emit rulesEdited();
    });
    refresh();
}

void RulesPage::refresh() {
    const apa::RuleSet& rs = ctx_->rules();
    default_action_->blockSignals(true);
    default_action_->setCurrentIndex(rs.default_action == apa::RuleAction::Deny ? 1 : 0);
    default_action_->blockSignals(false);
    table_->setRowCount(static_cast<int>(rs.rules.size()));
    for (int i = 0; i < static_cast<int>(rs.rules.size()); ++i) {
        const apa::Rule& r = rs.rules[static_cast<std::size_t>(i)];
        auto* enabled = new QTableWidgetItem(r.enabled ? "yes" : "no");
        enabled->setForeground(r.enabled ? currentTheme().success : currentTheme().text_muted);
        table_->setItem(i, 0, enabled);
        table_->setItem(i, 1, new QTableWidgetItem(QString::number(r.priority)));
        table_->setItem(i, 2, new QTableWidgetItem(QString::fromStdString(r.id)));
        table_->setItem(i, 3, new QTableWidgetItem(QString::fromStdString(r.name)));
        auto* action = new QTableWidgetItem(apa::ruleActionName(r.action));
        action->setForeground(r.action == apa::RuleAction::Deny ? currentTheme().danger : currentTheme().success);
        table_->setItem(i, 4, action);
        table_->setItem(i, 5, new QTableWidgetItem(QString::fromStdString(r.describeMatch())));
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setStretchLastSection(true);
    summary_->setText(QString("%1 rules, default action %2. %3").arg(rs.rules.size()).arg(apa::ruleActionName(rs.default_action)).arg(rs.source_path.empty() ? "" : "Loaded from " + QString::fromStdString(rs.source_path)));
}

void RulesPage::showResult() {
    auto r = ctx_->result();
    stats_->setRowCount(0);
    if (!r || r->filter_stats.per_rule.empty()) return;
    const auto& fs = r->filter_stats;
    stats_->setRowCount(static_cast<int>(fs.per_rule.size()) + 1);
    for (int i = 0; i < static_cast<int>(fs.per_rule.size()); ++i) {
        const auto& rs = fs.per_rule[static_cast<std::size_t>(i)];
        stats_->setItem(i, 0, new QTableWidgetItem(QString::fromStdString(rs.rule_id + " (" + rs.rule_name + ")")));
        stats_->setItem(i, 1, new QTableWidgetItem(apa::ruleActionName(rs.action)));
        stats_->setItem(i, 2, new QTableWidgetItem(QString::number(rs.packets)));
        stats_->setItem(i, 3, new QTableWidgetItem(formatBytesQ(rs.bytes)));
    }
    const int last = static_cast<int>(fs.per_rule.size());
    stats_->setItem(last, 0, new QTableWidgetItem("(default action)"));
    stats_->setItem(last, 1, new QTableWidgetItem(apa::ruleActionName(ctx_->rules().default_action)));
    stats_->setItem(last, 2, new QTableWidgetItem(QString::number(fs.default_action_hits)));
    stats_->setItem(last, 3, new QTableWidgetItem(""));
    summary_->setText(QString("Last analysis: %1 packets evaluated, %2 retained, %3 excluded (%4).")
                          .arg(fs.evaluated).arg(fs.retained).arg(fs.excluded).arg(formatBytesQ(fs.excluded_bytes)));
}

bool RulesPage::editRuleDialog(apa::Rule& rule, bool is_new) {
    QDialog dlg(this);
    dlg.setWindowTitle(is_new ? "Add rule" : "Edit rule");
    dlg.setMinimumWidth(620);
    auto* form = new QFormLayout(&dlg);
    auto* id = new QLineEdit(QString::fromStdString(rule.id), &dlg);
    auto* name = new QLineEdit(QString::fromStdString(rule.name), &dlg);
    auto* desc = new QLineEdit(QString::fromStdString(rule.description), &dlg);
    auto* enabled = new QCheckBox("Enabled", &dlg);
    enabled->setChecked(rule.enabled);
    auto* priority = new QSpinBox(&dlg);
    priority->setRange(-100000, 100000);
    priority->setValue(rule.priority);
    auto* action = new QComboBox(&dlg);
    action->addItems({"allow (retain)", "deny (exclude)"});
    action->setCurrentIndex(rule.action == apa::RuleAction::Deny ? 1 : 0);
    auto* src_ip = new QLineEdit(joinCidr(rule.match.src_ips), &dlg);
    auto* dst_ip = new QLineEdit(joinCidr(rule.match.dst_ips), &dlg);
    auto* any_ip = new QLineEdit(joinCidr(rule.match.any_ips), &dlg);
    auto* src_port = new QLineEdit(joinPorts(rule.match.src_ports), &dlg);
    auto* dst_port = new QLineEdit(joinPorts(rule.match.dst_ports), &dlg);
    auto* any_port = new QLineEdit(joinPorts(rule.match.any_ports), &dlg);
    auto* protocols = new QLineEdit(joinProto(rule.match.protocols), &dlg);
    auto* apps = new QLineEdit(joinStr(rule.match.applications), &dlg);
    auto* domains = new QLineEdit(joinStr(rule.match.domains), &dlg);
    auto* min_size = new QSpinBox(&dlg); min_size->setRange(0, 262144); min_size->setSpecialValueText("any"); min_size->setValue(rule.match.min_packet_size ? static_cast<int>(*rule.match.min_packet_size) : 0);
    auto* max_size = new QSpinBox(&dlg); max_size->setRange(0, 262144); max_size->setSpecialValueText("any"); max_size->setValue(rule.match.max_packet_size ? static_cast<int>(*rule.match.max_packet_size) : 0);
    auto* min_dur = new QDoubleSpinBox(&dlg); min_dur->setRange(0, 1e7); min_dur->setSpecialValueText("any"); min_dur->setValue(rule.match.min_duration_s.value_or(0));
    auto* max_dur = new QDoubleSpinBox(&dlg); max_dur->setRange(0, 1e7); max_dur->setSpecialValueText("any"); max_dur->setValue(rule.match.max_duration_s.value_or(0));
    auto* direction = new QComboBox(&dlg);
    direction->addItems({"any", "outbound (initiator -> responder)", "inbound (responder -> initiator)"});
    direction->setCurrentIndex(static_cast<int>(rule.match.direction));
    auto* time_from = new QLineEdit(rule.match.time_from ? QString::fromStdString(rule.match.time_from->toIsoString().substr(0, 19)) : QString(), &dlg);
    auto* time_to = new QLineEdit(rule.match.time_to ? QString::fromStdString(rule.match.time_to->toIsoString().substr(0, 19)) : QString(), &dlg);
    auto* confidence = new QComboBox(&dlg);
    confidence->addItems({"inferred or better", "confirmed only"});
    confidence->setCurrentIndex(rule.match.min_confidence == apa::Confidence::Confirmed ? 1 : 0);
    QStringList app_names;
    if (auto db = ctx_->signatures()) for (const auto& a : db->applications()) app_names << QString::fromStdString(a.name);
    apps->setToolTip("Comma separated application names from the signature database:\n" + app_names.join(", "));

    form->addRow("Id", id);
    form->addRow("Name", name);
    form->addRow("Description", desc);
    form->addRow("", enabled);
    form->addRow("Priority (higher first)", priority);
    form->addRow("Action", action);
    form->addRow("Source IP / CIDR (comma separated)", src_ip);
    form->addRow("Destination IP / CIDR", dst_ip);
    form->addRow("Either IP / CIDR", any_ip);
    form->addRow("Source ports (80, 8000-8080)", src_port);
    form->addRow("Destination ports", dst_port);
    form->addRow("Either port", any_port);
    form->addRow("Protocols (TCP, TLS, DNS, ...)", protocols);
    form->addRow("Applications", apps);
    form->addRow("Domains (*.example.com)", domains);
    form->addRow("Min packet size (bytes)", min_size);
    form->addRow("Max packet size (bytes)", max_size);
    form->addRow("Min flow duration (s)", min_dur);
    form->addRow("Max flow duration (s)", max_dur);
    form->addRow("Direction", direction);
    form->addRow("From time (UTC, YYYY-MM-DD HH:MM:SS)", time_from);
    form->addRow("To time (UTC)", time_to);
    form->addRow("Application confidence", confidence);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    while (dlg.exec() == QDialog::Accepted) {
        // Build a JSON document and let the rule parser validate everything consistently.
        QStringList match;
        auto arr = [](const QStringList& l) { QStringList q; for (const QString& s : l) q << "\"" + QString::fromStdString(apa::escapeJson(s.toStdString())) + "\""; return "[" + q.join(",") + "]"; };
        if (!src_ip->text().trimmed().isEmpty()) match << "\"src_ip\": " + arr(splitList(src_ip->text()));
        if (!dst_ip->text().trimmed().isEmpty()) match << "\"dst_ip\": " + arr(splitList(dst_ip->text()));
        if (!any_ip->text().trimmed().isEmpty()) match << "\"ip\": " + arr(splitList(any_ip->text()));
        if (!src_port->text().trimmed().isEmpty()) match << "\"src_port\": " + arr(splitList(src_port->text()));
        if (!dst_port->text().trimmed().isEmpty()) match << "\"dst_port\": " + arr(splitList(dst_port->text()));
        if (!any_port->text().trimmed().isEmpty()) match << "\"port\": " + arr(splitList(any_port->text()));
        if (!protocols->text().trimmed().isEmpty()) match << "\"protocol\": " + arr(splitList(protocols->text()));
        if (!apps->text().trimmed().isEmpty()) match << "\"application\": " + arr(splitList(apps->text()));
        if (!domains->text().trimmed().isEmpty()) match << "\"domain\": " + arr(splitList(domains->text()));
        if (min_size->value() > 0) match << QString("\"min_packet_size\": %1").arg(min_size->value());
        if (max_size->value() > 0) match << QString("\"max_packet_size\": %1").arg(max_size->value());
        if (min_dur->value() > 0) match << QString("\"min_duration\": %1").arg(min_dur->value());
        if (max_dur->value() > 0) match << QString("\"max_duration\": %1").arg(max_dur->value());
        if (direction->currentIndex() == 1) match << "\"direction\": \"outbound\"";
        if (direction->currentIndex() == 2) match << "\"direction\": \"inbound\"";
        if (!time_from->text().trimmed().isEmpty()) match << "\"time_from\": \"" + QString::fromStdString(apa::escapeJson(time_from->text().trimmed().toStdString())) + "\"";
        if (!time_to->text().trimmed().isEmpty()) match << "\"time_to\": \"" + QString::fromStdString(apa::escapeJson(time_to->text().trimmed().toStdString())) + "\"";
        if (confidence->currentIndex() == 1) match << "\"min_confidence\": \"confirmed\"";
        const QString json = QString("{\"rules\": [{\"id\": \"%1\", \"name\": \"%2\", \"description\": \"%3\", \"enabled\": %4, \"priority\": %5, \"action\": \"%6\", \"match\": {%7}}]}")
                                 .arg(QString::fromStdString(apa::escapeJson(id->text().trimmed().toStdString())), QString::fromStdString(apa::escapeJson(name->text().trimmed().toStdString())),
                                      QString::fromStdString(apa::escapeJson(desc->text().trimmed().toStdString())), enabled->isChecked() ? "true" : "false")
                                 .arg(priority->value()).arg(action->currentIndex() == 1 ? "deny" : "allow", match.join(", "));
        apa::RuleSet parsed;
        apa::Status st = parsed.loadFromJson(json.toStdString(), "rule editor");
        if (!st.ok() || parsed.rules.size() != 1) {
            QMessageBox::warning(&dlg, "Invalid rule", QString::fromStdString(st.message));
            continue;
        }
        if (parsed.rules[0].match.empty() && QMessageBox::question(&dlg, "Rule matches everything", "This rule has no conditions and will match every packet. Keep it?") != QMessageBox::Yes) continue;
        rule = parsed.rules[0];
        return true;
    }
    return false;
}

void RulesPage::addRule() {
    apa::Rule r;
    r.id = QString("rule-%1").arg(ctx_->rules().rules.size() + 1).toStdString();
    r.name = "New rule";
    if (!editRuleDialog(r, true)) return;
    for (const auto& existing : ctx_->rules().rules)
        if (existing.id == r.id) { QMessageBox::warning(this, "Duplicate id", "A rule with this id already exists."); return; }
    ctx_->rules().rules.push_back(r);
    refresh();
    emit rulesEdited();
}

void RulesPage::editRule() {
    const int row = table_->currentRow();
    if (row < 0 || row >= static_cast<int>(ctx_->rules().rules.size())) return;
    apa::Rule r = ctx_->rules().rules[static_cast<std::size_t>(row)];
    if (!editRuleDialog(r, false)) return;
    for (std::size_t i = 0; i < ctx_->rules().rules.size(); ++i)
        if (static_cast<int>(i) != row && ctx_->rules().rules[i].id == r.id) { QMessageBox::warning(this, "Duplicate id", "Another rule already uses this id."); return; }
    ctx_->rules().rules[static_cast<std::size_t>(row)] = r;
    refresh();
    emit rulesEdited();
}

void RulesPage::removeRule() {
    const int row = table_->currentRow();
    if (row < 0 || row >= static_cast<int>(ctx_->rules().rules.size())) return;
    ctx_->rules().rules.erase(ctx_->rules().rules.begin() + row);
    refresh();
    emit rulesEdited();
}

void RulesPage::toggleRule() {
    const int row = table_->currentRow();
    if (row < 0 || row >= static_cast<int>(ctx_->rules().rules.size())) return;
    auto& r = ctx_->rules().rules[static_cast<std::size_t>(row)];
    r.enabled = !r.enabled;
    refresh();
    table_->selectRow(row);
    emit rulesEdited();
}

void RulesPage::loadRules() {
    const QString path = QFileDialog::getOpenFileName(this, "Load rules", ctx_->settings().rules_path, "Rule files (*.json);;All files (*)");
    if (path.isEmpty()) return;
    apa::RuleSet rs;
    apa::Status st = rs.loadFromFile(path.toStdString());
    if (!st.ok()) { QMessageBox::critical(this, "Cannot load rules", QString::fromStdString(st.toString())); return; }
    ctx_->setRules(std::move(rs));
    ctx_->settings().rules_path = path;
    ctx_->settings().save();
    refresh();
    emit rulesEdited();
}

void RulesPage::saveRules() {
    QString path = QFileDialog::getSaveFileName(this, "Save rules", ctx_->settings().rules_path.isEmpty() ? "rules.json" : ctx_->settings().rules_path, "Rule files (*.json)");
    if (path.isEmpty()) return;
    apa::Status st = ctx_->rules().saveToFile(path.toStdString());
    if (!st.ok()) { QMessageBox::critical(this, "Cannot save rules", QString::fromStdString(st.toString())); return; }
    ctx_->rules().source_path = path.toStdString();
    ctx_->settings().rules_path = path;
    ctx_->settings().save();
    refresh();
}

void RulesPage::testRules() {
    if (!ctx_->result()) { QMessageBox::information(this, "No capture", "Open a capture file first; the rules are then evaluated against it."); return; }
    emit requestReanalysis();
}

}  // namespace gui
