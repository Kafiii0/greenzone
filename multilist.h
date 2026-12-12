#ifndef MULTILIST_H_INCLUDED
#define MULTILIST_H_INCLUDED

#include <iostream>
#include <string>

#define nil nullptr

using namespace std;

typedef struct elmParent *addressParent;
typedef struct elmChild *addressChild;

struct infotypeParent{
    string idServer;
    string hostname;
    string ipAddress;
    string os;
    string environment;
};

struct infotypeChild{
    string cveID;
    string namaKerentanan;
    float cvss;
    string severity;
    string status;
};

struct elmChild{
    infotypeChild info;
    addressChild next;
    addressChild prev;
};

struct ListChild{
    addressChild first;
    addressChild last;
};

struct elmParent{
    infotypeParent info;
    ListChild child;
    addressParent next;
    addressParent prev;
};

struct ListParent{
    addressParent first;
    addressParent last;
};

void createListParent(ListParent &L);
bool isEmptyParent(ListParent L);
int sizeParent(ListParent L);
void deleteAllParent(ListParent &L);

void createListChild(ListChild &L);
bool isEmptyChild(ListChild L);
int sizeChild(ListChild L);
void deleteAllChild(ListChild &L);
void printInfoChild(ListChild L);
addressChild searchChildList(ListChild L, string cveID);

addressParent createParent(string idServer, string hostname, string ipAddress, string os, string environment);
void insertParent(ListParent &L, addressParent &p);
void deleteParent(ListParent &L, string idServer);
addressParent findParent(ListParent L, string idServer);
void printParent(ListParent L);

addressChild createChild(string cveID, string namaKerentanan, float cvss, string status);
void insertChild(addressParent p, addressChild &c);
void deleteChild(addressParent p, string cveID);
addressChild findChild(ListParent L, string cveID, addressParent &parentKetemu);
void printChild(addressParent p);

void printAll(ListParent L);

string getSeverity(float cvss);
void updateParent(addressParent p, string hostname, string ipAddress, string os, string environment);
void updateChildStatus(addressParent p, string cveID, string statusBaru);
void printServerByCVE(ListParent L, string cveID);
void printDetailParent(addressParent p);
void printDetailChild(addressChild c);
int countByStatus(addressParent p, string status);
float hitungRiskScore(addressParent p);
void printRekap(ListParent L);

int getStatusUrgency(string status);
void sortChildByUrgency(addressParent p);
void sortParentByUrgency(ListParent &L);
void sortAllByUrgency(ListParent &L);
addressParent findParentByKeyword(ListParent L, string keyword);
void printFullDetailParent(addressParent p);
void printAllServerDetail(ListParent L);

#endif // MULTILIST_H_INCLUDED
