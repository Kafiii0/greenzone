#include <iostream>
#include <string>
#include "multilist.h"
using namespace std;

string pilihEnvironment(bool bolehKosong){
    string p;

    cout << "  1. Production" << endl;
    cout << "  2. Staging" << endl;
    cout << "  3. Development" << endl;
    if (bolehKosong){
        cout << "  0. (tidak diubah)" << endl;
    }
    cout << "Pilih environment: ";
    cin >> p;
    while (p != "1" && p != "2" && p != "3" && !(bolehKosong && p == "0")){
        cout << "Pilihan tidak valid, ulangi: ";
        cin >> p;
    }

    if (p == "1"){
        return "Production";
    }else if (p == "2"){
        return "Staging";
    }else if (p == "3"){
        return "Development";
    }else{
        return "";
    }
}
string pilihStatus(){
    string p;

    cout << "  1. Open" << endl;
    cout << "  2. In Progress" << endl;
    cout << "  3. Patched" << endl;
    cout << "Pilih status [1-3]: ";
    cin >> p;
    while (p != "1" && p != "2" && p != "3"){
        cout << "Pilihan tidak valid, ulangi: ";
        cin >> p;
    }

    if (p == "1"){
        return "Open";
    }else if (p == "2"){
        return "In Progress";
    }else{
        return "Patched";
    }
}
void menuTambahServer(ListParent &L){
    string id, host, ip, os, env;
    addressParent p;

    cout << "--- Tambah Server (tanpa spasi, gunakan _ jika perlu) ---" << endl;
    cout << "ID Server (mis. SRV-005): ";
    cin >> id;
    cout << "Hostname                : ";
    cin >> host;
    cout << "IP Address              : ";
    cin >> ip;
    cout << "Sistem Operasi          : ";
    cin >> os;
    env = pilihEnvironment(false);
    p = createParent(id, host, ip, os, env);
    insertParent(L, p);
}
void menuHapusServer(ListParent &L){
    string id;

    cout << "--- Hapus Server (beserta seluruh kerentanannya) ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "ID Server yang dihapus: ";
        cin >> id;
        deleteParent(L, id);
    }
}
void menuCariServer(ListParent L){
    string key;
    addressParent s;

    cout << "--- Cari & Tampilkan Detail Server ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "Ketik ID Server / Hostname / IP Address: ";
        cin >> key;
        s = findParent(L, key);
        if (s == nil){
            s = findParentByKeyword(L, key);
        }
        if (s == nil){
            cout << "Server dengan kata kunci '" << key << "' tidak ditemukan." << endl;
        }else{
            printFullDetailParent(s);
        }
    }
}
void menuUpdateServer(ListParent &L){
    string id, host, ip, os, env;
    addressParent s;

    cout << "--- Update Data Server ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "ID Server: ";
        cin >> id;
        s = findParent(L, id);
        if (s == nil){
            cout << "Server tidak ditemukan." << endl;
        }else{
            cout << "(ketik - jika tidak ingin mengubah)" << endl;
            cout << "Hostname baru   : ";
            cin >> host;
            cout << "IP Address baru : ";
            cin >> ip;
            cout << "OS baru         : ";
            cin >> os;
            env = pilihEnvironment(true);
            if (host == "-"){
                host = "";
            }
            if (ip == "-"){
                ip = "";
            }
            if (os == "-"){
                os = "";
            }
            updateParent(s, host, ip, os, env);
        }
    }
}
void menuTambahVuln(ListParent &L){
    string id, cve, nama, status;
    float cvss;
    addressParent p;
    addressChild c;

    cout << "--- Tambah Kerentanan ke Server (tanpa spasi, gunakan _) ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong, tambahkan server terlebih dahulu." << endl;
    }else{
        printParent(L);
        cout << "ID Server tujuan: ";
        cin >> id;
        p = findParent(L, id);
        if (p == nil){
            cout << "Server tidak ditemukan." << endl;
        }else{
            cout << "CVE ID (mis. CVE-2024-1234): ";
            cin >> cve;
            cout << "Nama kerentanan            : ";
            cin >> nama;
            do{
                cout << "Skor CVSS (0.0 - 10.0)     : ";
                cin >> cvss;
            }while (cvss < 0 || cvss > 10);
            status = pilihStatus();
            c = createChild(cve, nama, cvss, status);
            insertChild(p, c);
        }
    }
}
void menuHapusVuln(ListParent &L){
    string id, cve;
    addressParent s;

    cout << "--- Hapus Kerentanan dari Server ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "ID Server: ";
        cin >> id;
        s = findParent(L, id);
        if (s == nil){
            cout << "Server tidak ditemukan." << endl;
        }else{
            printChild(s);
            if (!isEmptyChild(s->child)){
                cout << "CVE ID yang dihapus: ";
                cin >> cve;
                deleteChild(s, cve);
            }
        }
    }
}
void menuCariVuln(ListParent L){
    string cve;
    addressParent s;
    addressChild c;

    cout << "--- Cari Kerentanan (CVE) ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "CVE ID: ";
        cin >> cve;
        c = findChild(L, cve, s);
        if (c == nil){
            cout << "CVE " << cve << " tidak tercatat pada server manapun." << endl;
        }else{
            printDetailChild(c);
            cout << endl;
            printServerByCVE(L, cve);
        }
    }
}
void menuTampilVuln(ListParent &L){
    string id;
    addressParent s;

    cout << "--- Tampil Kerentanan Suatu Server ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "ID Server: ";
        cin >> id;
        s = findParent(L, id);
        if (s == nil){
            cout << "Server tidak ditemukan." << endl;
        }else{
            printChild(s);
        }
    }
}
void menuUpdateStatus(ListParent &L){
    string id, cve, status;
    addressParent s;

    cout << "--- Update Status Kerentanan ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        printParent(L);
        cout << "ID Server: ";
        cin >> id;
        s = findParent(L, id);
        if (s == nil){
            cout << "Server tidak ditemukan." << endl;
        }else{
            printChild(s);
            if (!isEmptyChild(s->child)){
                cout << "CVE ID: ";
                cin >> cve;
                status = pilihStatus();
                updateChildStatus(s, cve, status);
            }
        }
    }
}
void menuUrutkanUrgency(ListParent &L){
    string p, key;
    addressParent s;

    cout << "--- Urutkan Data Berdasarkan Urgency (Tertinggi -> Terendah) ---" << endl;
    if (isEmptyParent(L)){
        cout << "Data server kosong." << endl;
    }else{
        cout << "  1. Urutkan seluruh server & kerentanan (Risk Score & Status/CVSS)" << endl;
        cout << "  2. Urutkan kerentanan pada satu server saja" << endl;
        cout << "Pilih [1-2]: ";
        cin >> p;
        while (p != "1" && p != "2"){
            cout << "Pilihan tidak valid, ulangi: ";
            cin >> p;
        }
        if (p == "1"){
            sortAllByUrgency(L);
            cout << "Seluruh server dan kerentanan berhasil diurutkan dari urgency tertinggi." << endl;
            printAll(L);
        }else{
            printParent(L);
            cout << "Ketik ID Server / Hostname / IP: ";
            cin >> key;
            s = findParentByKeyword(L, key);
            if (s == nil){
                cout << "Server tidak ditemukan." << endl;
            }else{
                sortChildByUrgency(s);
                cout << "Kerentanan pada server " << s->info.idServer << " berhasil diurutkan." << endl;
                printFullDetailParent(s);
            }
        }
    }
}
void tampilMenu(){
    cout << endl;
    cout << "==================================================" << endl;
    cout << "   SERVER ASSET & VULNERABILITY TRACKER (MLL)" << endl;
    cout << "==================================================" << endl;
    cout << " --- SERVER (PARENT) ---" << endl;
    cout << "  1. Tambah server" << endl;
    cout << "  2. Hapus server" << endl;
    cout << "  3. Cari & tampilkan detail server (ID / Hostname / IP)" << endl;
    cout << "  4. Tampilkan semua server" << endl;
    cout << "  5. Update data server" << endl;
    cout << " --- KERENTANAN (CHILD) ---" << endl;
    cout << "  6. Tambah kerentanan ke server" << endl;
    cout << "  7. Hapus kerentanan dari server" << endl;
    cout << "  8. Cari kerentanan (CVE)" << endl;
    cout << "  9. Tampilkan kerentanan suatu server" << endl;
    cout << " 10. Update status kerentanan" << endl;
    cout << " --- LAPORAN ---" << endl;
    cout << " 11. Tampilkan seluruh data (printAll)" << endl;
    cout << " 12. Rekapitulasi per server" << endl;
    cout << " 13. Tampilkan semua server beserta detailnya" << endl;
    cout << " 14. Urutkan data berdasarkan urgency (tertinggi -> terendah)" << endl;
    cout << "  0. Keluar" << endl;
    cout << "--------------------------------------------------" << endl;
}
int main(){
    ListParent L;
    string pilih = "";

    createListParent(L);

    while (pilih != "0"){
        tampilMenu();
        cout << "Pilih menu: ";
        cin >> pilih;
        cout << endl;
        if (pilih == "1"){
            menuTambahServer(L);
        }else if (pilih == "2"){
            menuHapusServer(L);
        }else if (pilih == "3"){
            menuCariServer(L);
        }else if (pilih == "4"){
            printParent(L);
        }else if (pilih == "5"){
            menuUpdateServer(L);
        }else if (pilih == "6"){
            menuTambahVuln(L);
        }else if (pilih == "7"){
            menuHapusVuln(L);
        }else if (pilih == "8"){
            menuCariVuln(L);
        }else if (pilih == "9"){
            menuTampilVuln(L);
        }else if (pilih == "10"){
            menuUpdateStatus(L);
        }else if (pilih == "11"){
            printAll(L);
        }else if (pilih == "12"){
            printRekap(L);
        }else if (pilih == "13"){
            printAllServerDetail(L);
        }else if (pilih == "14"){
            menuUrutkanUrgency(L);
        }else if (pilih == "0"){
            cout << "Terima kasih. Program selesai." << endl;
        }else{
            cout << "Menu tidak valid." << endl;
        }
    }

    deleteAllParent(L);
    return 0;
}
