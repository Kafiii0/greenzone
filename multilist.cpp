#include "multilist.h"

void createListParent(ListParent &L){
    L.first = nil;
    L.last = nil;
}
bool isEmptyParent(ListParent L){
    return L.first == nil;
}
int sizeParent(ListParent L){
    int n = 0;
    addressParent p = L.first;

    while (p != nil){
        n++;
        p = p->next;
    }
    return n;
}
void deleteAllParent(ListParent &L){
    addressParent p;

    while (L.first != nil){
        p = L.first;
        L.first = p->next;
        deleteAllChild(p->child);
        delete p;
    }
    L.last = nil;
}
void createListChild(ListChild &L){
    L.first = nil;
    L.last = nil;
}
bool isEmptyChild(ListChild L){
    return L.first == nil;
}
int sizeChild(ListChild L){
    int n = 0;
    addressChild p = L.first;

    while (p != nil){
        n++;
        p = p->next;
    }
    return n;
}
void deleteAllChild(ListChild &L){
    addressChild p;

    while (L.first != nil){
        p = L.first;
        L.first = p->next;
        delete p;
    }
    L.last = nil;
}
void printInfoChild(ListChild L){
    int no = 1;
    addressChild p = L.first;

    if (isEmptyChild(L)){
        cout << "  (Server ini belum memiliki data kerentanan)" << endl;
    }else{
        cout << "  No | CVE ID | Nama Kerentanan | CVSS | Severity | Status" << endl;
        cout << "  ------------------------------------------------------------" << endl;
        while (p != nil){
            cout << "  " << no << " | " << p->info.cveID << " | " << p->info.namaKerentanan
                 << " | " << p->info.cvss << " | " << p->info.severity
                 << " | " << p->info.status << endl;
            no++;
            p = p->next;
        }
    }
}
addressChild searchChildList(ListChild L, string cveID){
    addressChild p = L.first;

    while (p != nil && p->info.cveID != cveID){
        p = p->next;
    }
    return p;
}
addressParent createParent(string idServer, string hostname, string ipAddress, string os, string environment){
    addressParent p;

    if (idServer == ""){
        return nil;
    }
    p = new elmParent;
    p->info.idServer = idServer;
    p->info.hostname = hostname;
    p->info.ipAddress = ipAddress;
    p->info.os = os;
    p->info.environment = environment;
    p->next = nil;
    p->prev = nil;
    createListChild(p->child);
    return p;
}
addressParent findParent(ListParent L, string idServer){
    addressParent p = L.first;

    while (p != nil && p->info.idServer != idServer){
        p = p->next;
    }
    return p;
}
void insertParent(ListParent &L, addressParent &p){
    if (p == nil){
        cout << "Elemen server tidak valid (ID kosong)." << endl;
    }else if (findParent(L, p->info.idServer) != nil){
        cout << "ID server " << p->info.idServer << " sudah terdaftar." << endl;
        delete p;
        p = nil;
    }else{
        if (isEmptyParent(L)){
            L.first = p;
            L.last = p;
        }else{
            p->prev = L.last;
            L.last->next = p;
            L.last = p;
        }
        cout << "Server " << p->info.idServer << " (" << p->info.hostname << ") berhasil ditambahkan." << endl;
    }
}
void deleteParent(ListParent &L, string idServer){
    addressParent p;
    string host;
    int jumlah;

    if (isEmptyParent(L)){
        cout << "Data server kosong, tidak ada yang dapat dihapus." << endl;
    }else{
        p = findParent(L, idServer);
        if (p == nil){
            cout << "Server dengan ID " << idServer << " tidak ditemukan." << endl;
        }else{
            host = p->info.hostname;
            jumlah = sizeChild(p->child);
            if (p == L.first && p == L.last){
                L.first = nil;
                L.last = nil;
            }else if (p == L.first){
                L.first = p->next;
                L.first->prev = nil;
            }else if (p == L.last){
                L.last = p->prev;
                L.last->next = nil;
            }else{
                p->prev->next = p->next;
                p->next->prev = p->prev;
            }
            deleteAllChild(p->child);
            delete p;
            cout << "Server " << idServer << " (" << host << ") dihapus beserta " << jumlah << " kerentanan miliknya." << endl;
        }
    }
}
void printParent(ListParent L){
    int no = 1;
    addressParent p = L.first;

    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "No | ID | Hostname | IP Address | OS | Environment | Jumlah Vuln" << endl;
        cout << "------------------------------------------------------------------" << endl;
        while (p != nil){
            cout << no << " | " << p->info.idServer << " | " << p->info.hostname
                 << " | " << p->info.ipAddress << " | " << p->info.os
                 << " | " << p->info.environment << " | " << sizeChild(p->child) << endl;
            no++;
            p = p->next;
        }
        cout << "------------------------------------------------------------------" << endl;
        cout << "Total server: " << sizeParent(L) << endl;
    }
}
string getSeverity(float cvss){
    if (cvss <= 0){
        return "None";
    }else if (cvss < 4){
        return "Low";
    }else if (cvss < 7){
        return "Medium";
    }else if (cvss < 9){
        return "High";
    }else{
        return "Critical";
    }
}
addressChild createChild(string cveID, string namaKerentanan, float cvss, string status){
    addressChild c;

    if (cveID == "" || cvss < 0 || cvss > 10){
        return nil;
    }
    if (status != "Open" && status != "In Progress" && status != "Patched"){
        return nil;
    }
    c = new elmChild;
    c->info.cveID = cveID;
    c->info.namaKerentanan = namaKerentanan;
    c->info.cvss = cvss;
    c->info.severity = getSeverity(cvss);
    c->info.status = status;
    c->next = nil;
    c->prev = nil;
    return c;
}
addressChild findChild(ListParent L, string cveID, addressParent &parentKetemu){
    addressParent p = L.first;
    addressChild c;

    parentKetemu = nil;
    while (p != nil){
        c = p->child.first;
        while (c != nil){
            if (c->info.cveID == cveID){
                parentKetemu = p;
                return c;
            }
            c = c->next;
        }
        p = p->next;
    }
    return nil;
}
void insertChild(addressParent p, addressChild &c){
    if (p == nil){
        cout << "Server tidak ditemukan, kerentanan tidak ditambahkan." << endl;
        if (c != nil){
            delete c;
            c = nil;
        }
    }else if (c == nil){
        cout << "Data kerentanan tidak valid." << endl;
    }else if (searchChildList(p->child, c->info.cveID) != nil){
        cout << c->info.cveID << " sudah tercatat pada server " << p->info.idServer << "." << endl;
        delete c;
        c = nil;
    }else{
        if (isEmptyChild(p->child)){
            p->child.first = c;
            p->child.last = c;
        }else{
            c->prev = p->child.last;
            p->child.last->next = c;
            p->child.last = c;
        }
        cout << c->info.cveID << " (" << c->info.severity << ", CVSS " << c->info.cvss << ") ditambahkan ke server " << p->info.idServer << "." << endl;
    }
}
void deleteChild(addressParent p, string cveID){
    addressChild target;

    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else if (isEmptyChild(p->child)){
        cout << "Server " << p->info.idServer << " belum memiliki kerentanan." << endl;
    }else{
        target = searchChildList(p->child, cveID);
        if (target == nil){
            cout << cveID << " tidak ditemukan pada server " << p->info.idServer << "." << endl;
        }else{
            if (target == p->child.first && target == p->child.last){
                p->child.first = nil;
                p->child.last = nil;
            }else if (target == p->child.first){
                p->child.first = target->next;
                p->child.first->prev = nil;
            }else if (target == p->child.last){
                p->child.last = target->prev;
                p->child.last->next = nil;
            }else{
                target->prev->next = target->next;
                target->next->prev = target->prev;
            }
            delete target;
            cout << cveID << " dihapus dari server " << p->info.idServer << "." << endl;
        }
    }
}
void printChild(addressParent p){
    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else{
        cout << "Kerentanan pada server " << p->info.idServer << " (" << p->info.hostname
             << ") - total " << sizeChild(p->child) << ":" << endl;
        printInfoChild(p->child);
    }
}
void printAll(ListParent L){
    int no = 1;
    addressParent p = L.first;
    addressChild c;

    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "================ SERVER ASSET & VULNERABILITY TRACKER ================" << endl;
        while (p != nil){
            cout << "[" << no << "] " << p->info.idServer << " | " << p->info.hostname
                 << " | " << p->info.ipAddress << " | " << p->info.os
                 << " | " << p->info.environment << endl;
            if (isEmptyChild(p->child)){
                cout << "     -> (belum memiliki kerentanan)" << endl;
            }else{
                cout << "     Kerentanan (" << sizeChild(p->child) << "):" << endl;
                c = p->child.first;
                while (c != nil){
                    cout << "     -> " << c->info.cveID << " | " << c->info.namaKerentanan
                         << " | CVSS " << c->info.cvss << " | " << c->info.severity
                         << " | " << c->info.status << endl;
                    c = c->next;
                }
            }
            no++;
            p = p->next;
        }
        cout << "======================================================================" << endl;
        cout << "Total server: " << sizeParent(L) << endl;
    }
}
void updateParent(addressParent p, string hostname, string ipAddress, string os, string environment){
    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else{
        if (hostname != ""){
            p->info.hostname = hostname;
        }
        if (ipAddress != ""){
            p->info.ipAddress = ipAddress;
        }
        if (os != ""){
            p->info.os = os;
        }
        if (environment != ""){
            p->info.environment = environment;
        }
        cout << "Data server " << p->info.idServer << " berhasil diperbarui." << endl;
    }
}
void updateChildStatus(addressParent p, string cveID, string statusBaru){
    addressChild c;
    string lama;

    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else if (statusBaru != "Open" && statusBaru != "In Progress" && statusBaru != "Patched"){
        cout << "Status tidak valid." << endl;
    }else{
        c = searchChildList(p->child, cveID);
        if (c == nil){
            cout << cveID << " tidak ditemukan pada server " << p->info.idServer << "." << endl;
        }else{
            lama = c->info.status;
            c->info.status = statusBaru;
            cout << "Status " << cveID << " pada " << p->info.idServer << ": " << lama << " -> " << statusBaru << endl;
        }
    }
}
void printServerByCVE(ListParent L, string cveID){
    int ketemu = 0;
    addressParent p = L.first;
    addressChild c;

    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "Server yang terdampak " << cveID << ":" << endl;
        while (p != nil){
            c = searchChildList(p->child, cveID);
            if (c != nil){
                ketemu++;
                cout << "  - " << p->info.idServer << " | " << p->info.hostname
                     << " | " << p->info.environment << " | status: " << c->info.status << endl;
            }
            p = p->next;
        }
        if (ketemu == 0){
            cout << "  Tidak ada server yang terdampak " << cveID << "." << endl;
        }else{
            cout << "  Total server terdampak: " << ketemu << endl;
        }
    }
}
void printDetailParent(addressParent p){
    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else{
        cout << "ID Server   : " << p->info.idServer << endl;
        cout << "Hostname    : " << p->info.hostname << endl;
        cout << "IP Address  : " << p->info.ipAddress << endl;
        cout << "OS          : " << p->info.os << endl;
        cout << "Environment : " << p->info.environment << endl;
        cout << "Kerentanan  : " << sizeChild(p->child) << " (aktif: "
             << sizeChild(p->child) - countByStatus(p, "Patched") << ")" << endl;
        cout << "Risk score  : " << hitungRiskScore(p) << endl;
    }
}
void printDetailChild(addressChild c){
    if (c == nil){
        cout << "Kerentanan tidak ditemukan." << endl;
    }else{
        cout << "CVE ID      : " << c->info.cveID << endl;
        cout << "Nama        : " << c->info.namaKerentanan << endl;
        cout << "CVSS        : " << c->info.cvss << endl;
        cout << "Severity    : " << c->info.severity << endl;
        cout << "Status      : " << c->info.status << endl;
    }
}
int countByStatus(addressParent p, string status){
    int n = 0;
    addressChild c;

    if (p != nil){
        c = p->child.first;
        while (c != nil){
            if (c->info.status == status){
                n++;
            }
            c = c->next;
        }
    }
    return n;
}
float hitungRiskScore(addressParent p){
    float total = 0;
    addressChild c;

    if (p != nil){
        c = p->child.first;
        while (c != nil){
            if (c->info.status != "Patched"){
                total = total + c->info.cvss;
            }
            c = c->next;
        }
    }
    return total;
}
void printRekap(ListParent L){
    int tVuln = 0, tOpen = 0, tProg = 0, tPatch = 0, tCrit = 0;
    float tRisk = 0, risk;
    int total, open, prog, patch, critAktif;
    addressParent p = L.first;
    addressChild c;

    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "ID | Hostname | Total | Open | InProgress | Patched | CritAktif | Risk" << endl;
        cout << "------------------------------------------------------------------" << endl;
        while (p != nil){
            total = sizeChild(p->child);
            open = countByStatus(p, "Open");
            prog = countByStatus(p, "In Progress");
            patch = countByStatus(p, "Patched");
            risk = hitungRiskScore(p);
            critAktif = 0;
            c = p->child.first;
            while (c != nil){
                if (c->info.severity == "Critical" && c->info.status != "Patched"){
                    critAktif++;
                }
                c = c->next;
            }
            cout << p->info.idServer << " | " << p->info.hostname << " | " << total
                 << " | " << open << " | " << prog << " | " << patch
                 << " | " << critAktif << " | " << risk << endl;
            tVuln += total;
            tOpen += open;
            tProg += prog;
            tPatch += patch;
            tCrit += critAktif;
            tRisk += risk;
            p = p->next;
        }
        cout << "------------------------------------------------------------------" << endl;
        cout << "TOTAL | " << tVuln << " | " << tOpen << " | " << tProg
             << " | " << tPatch << " | " << tCrit << " | " << tRisk << endl;
        cout << "Jumlah server: " << sizeParent(L) << endl;
    }
}
int getStatusUrgency(string status){
    if (status == "Open"){
        return 3;
    }else if (status == "In Progress"){
        return 2;
    }else if (status == "Patched"){
        return 1;
    }else{
        return 0;
    }
}
bool isChildMoreUrgent(addressChild a, addressChild b){
    int urgA = getStatusUrgency(a->info.status);
    int urgB = getStatusUrgency(b->info.status);

    if (urgA != urgB){
        return urgA > urgB;
    }
    if (a->info.cvss != b->info.cvss){
        return a->info.cvss > b->info.cvss;
    }
    return a->info.cveID < b->info.cveID;
}
bool isParentMoreUrgent(addressParent a, addressParent b){
    float riskA = hitungRiskScore(a);
    float riskB = hitungRiskScore(b);
    int aktifA, aktifB;

    if (riskA != riskB){
        return riskA > riskB;
    }
    aktifA = sizeChild(a->child) - countByStatus(a, "Patched");
    aktifB = sizeChild(b->child) - countByStatus(b, "Patched");
    if (aktifA != aktifB){
        return aktifA > aktifB;
    }
    return a->info.idServer < b->info.idServer;
}
void sortChildByUrgency(addressParent p){
    addressChild i, j, palingUrgent;
    infotypeChild tmp;

    if (p == nil || isEmptyChild(p->child) || p->child.first == p->child.last){
        return;
    }
    i = p->child.first;
    while (i != nil){
        palingUrgent = i;
        j = i->next;
        while (j != nil){
            if (isChildMoreUrgent(j, palingUrgent)){
                palingUrgent = j;
            }
            j = j->next;
        }
        if (palingUrgent != i){
            tmp = i->info;
            i->info = palingUrgent->info;
            palingUrgent->info = tmp;
        }
        i = i->next;
    }
}
void sortParentByUrgency(ListParent &L){
    addressParent i, j, palingUrgent;
    infotypeParent tmpInfo;
    ListChild tmpChild;

    if (isEmptyParent(L) || L.first == L.last){
        return;
    }
    i = L.first;
    while (i != nil){
        palingUrgent = i;
        j = i->next;
        while (j != nil){
            if (isParentMoreUrgent(j, palingUrgent)){
                palingUrgent = j;
            }
            j = j->next;
        }
        if (palingUrgent != i){
            tmpInfo = i->info;
            i->info = palingUrgent->info;
            palingUrgent->info = tmpInfo;

            tmpChild = i->child;
            i->child = palingUrgent->child;
            palingUrgent->child = tmpChild;
        }
        i = i->next;
    }
}
void sortAllByUrgency(ListParent &L){
    addressParent p = L.first;

    if (isEmptyParent(L)){
        return;
    }
    while (p != nil){
        sortChildByUrgency(p);
        p = p->next;
    }
    sortParentByUrgency(L);
}
addressParent findParentByKeyword(ListParent L, string keyword){
    addressParent p = L.first;

    while (p != nil){
        if (p->info.idServer == keyword || p->info.hostname == keyword || p->info.ipAddress == keyword){
            return p;
        }
        p = p->next;
    }
    return nil;
}
void printFullDetailParent(addressParent p){
    int critAktif = 0;
    addressChild c;

    if (p == nil){
        cout << "Server tidak ditemukan." << endl;
    }else{
        c = p->child.first;
        while (c != nil){
            if (c->info.severity == "Critical" && c->info.status != "Patched"){
                critAktif++;
            }
            c = c->next;
        }
        cout << "------------------------------------------------------------------" << endl;
        printDetailParent(p);
        cout << "Status      : Open=" << countByStatus(p, "Open")
             << " | In Progress=" << countByStatus(p, "In Progress")
             << " | Patched=" << countByStatus(p, "Patched")
             << " | Critical Aktif=" << critAktif << endl;
        cout << "Daftar Kerentanan:" << endl;
        printInfoChild(p->child);
        cout << "------------------------------------------------------------------" << endl;
    }
}
void printAllServerDetail(ListParent L){
    int no = 1;
    addressParent p = L.first;

    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "============= DETAIL SELURUH SERVER & KERENTANANNYA =============" << endl;
        while (p != nil){
            cout << endl << "[Server #" << no << "]" << endl;
            printFullDetailParent(p);
            no++;
            p = p->next;
        }
        cout << "Total server: " << sizeParent(L) << endl;
    }
}
